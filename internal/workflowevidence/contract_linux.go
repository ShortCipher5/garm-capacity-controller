// Package workflowevidence implements the read-only local handoff between independent
// workflow metadata and exact counter owners and the installed capacity gateway.
// Neither owner chooses its capabilities or provides a precomputed recommendation.
package workflowevidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"golang.org/x/sys/unix"
)

const Version = "garm/workflow-evidence/v1"
const MaxFrame = 4 << 20
const maxJobs = 256
const maxPoints = 120
const leaseLimit = 5 * time.Minute

var ErrUnavailable = errors.New("qualified local workflow evidence unavailable")

type Pin struct {
	Socket    string `json:"socket"`
	PeerUID   uint32 `json:"peer_uid"`
	PublicKey string `json:"ed25519_public_key"`
}
type Config struct {
	RepositoryID int64 `json:"repository_id"`
	WorkflowID   int64 `json:"workflow_id"`
	Metadata     Pin   `json:"metadata"`
	Capture      Pin   `json:"capture"`
}

func (p Pin) key() ed25519.PublicKey {
	b, e := hex.DecodeString(p.PublicKey)
	if e != nil || len(b) != ed25519.PublicKeySize || bytes.Equal(b, make([]byte, 32)) || hex.EncodeToString(b) != p.PublicKey {
		return nil
	}
	return b
}
func (c Config) Valid() bool {
	good := func(p Pin) bool {
		return p.PeerUID != 0 && p.PeerUID != uint32(os.Geteuid()) && p.key() != nil && filepath.IsAbs(p.Socket) && filepath.Clean(p.Socket) == p.Socket && len(p.Socket) < 108 && p.Socket != "/"
	}
	return c.RepositoryID > 0 && c.WorkflowID > 0 && good(c.Metadata) && good(c.Capture) && c.Metadata.PeerUID != c.Capture.PeerUID && c.Metadata.PublicKey != c.Capture.PublicKey && c.Metadata.Socket != c.Capture.Socket
}

// Nonce is freshly generated for each read, including retries at the same revision.
// AsOf is timing-owner time, NOT a new observation time for retained samples.
type Request struct {
	Version, Role, Nonce string
	AsOf                 time.Time
	Target               cihealthsource.HistoryExpectation
}
type Reply struct {
	Body      json.RawMessage
	Signature []byte
}
type Metadata struct {
	Key      cihealth.WorkflowResourceKey
	Shape    cihealth.JobSizingShape
	From     time.Time
	Coverage cihealth.TrendCoverage
	Rows     []JobMetadata
}
type JobMetadata struct {
	Job        cihealth.JobKey
	Key        cihealth.WorkflowResourceKey
	Shape      cihealth.JobSizingShape
	Risks      cihealth.JobSizingRisk
	RiskKnown  bool
	Enrollment cihealth.EnrolledRowScope
	Assignment cihealth.StockJobExecutionObservation
	Row        cihealth.StockRowEvidence
}
type Capture struct{ Jobs []CapturedJob }
type CapturedJob struct {
	Job cihealth.JobKey
	// AcceptedAt is the original time of qualifying and retaining the captured job;
	// reading it from another generation must never refresh that original evidence.
	AcceptedAt       time.Time
	Origin           cihealth.VerifiedProviderOrigin
	Initial, Closing cihealth.StockJobResourceBinding
	Exclusive        cihealth.StockJobExecutionObservation
	MaxGap           time.Duration
	Points           []Point
}
type Point struct {
	Runtime cihealth.StockRunnerIncarnation
	Sample  cihealth.JobResourceSample
}

// SigningMessage binds the exact request (role, random challenge and cursor) and
// exact response bytes. Production signers reside with their own evidence, NOT here.
func SigningMessage(req Request, body []byte) []byte {
	r, _ := json.Marshal(req)
	h := sha256.New()
	h.Write([]byte(Version + "\x00"))
	h.Write(r)
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}
func canonical(raw []byte, out any) bool {
	if json.Unmarshal(raw, out) != nil {
		return false
	}
	again, e := json.Marshal(out)
	return e == nil && bytes.Equal(raw, again)
}

// Enforce shape budgets before allocating typed row/sample slices. A short
// JSON array of empty objects can otherwise expand far beyond a frame's byte
// limit when decoded directly into a large capture struct.
func boundedBody(body []byte) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var visit func(int, string) bool
	visit = func(depth int, field string) bool {
		if depth > 16 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		delim, container := tok.(json.Delim)
		if !container {
			return true
		}
		switch delim {
		case '{':
			for n := 0; d.More(); n++ {
				if n >= 32 {
					return false
				}
				k, e := d.Token()
				name, ok := k.(string)
				if !ok || e != nil || !visit(depth+1, name) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim('}')
		case '[':
			limit := 0
			if depth == 1 && (field == "Rows" || field == "Jobs") {
				limit = maxJobs
			} else if depth == 3 && field == "Points" {
				limit = maxPoints
			} else {
				return false
			}
			for n := 0; d.More(); n++ {
				if n >= limit || !visit(depth+1, "") {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim(']')
		}
		return false
	}
	if !visit(0, "") {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func ReadFrame(r io.Reader, max int) ([]byte, error) {
	var b [4]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return nil, ErrUnavailable
	}
	n := binary.BigEndian.Uint32(b[:])
	if n == 0 || int64(n) > int64(max) {
		return nil, ErrUnavailable
	}
	data := make([]byte, int(n))
	if _, e := io.ReadFull(r, data); e != nil {
		return nil, ErrUnavailable
	}
	return data, nil
}
func WriteFrame(w io.Writer, data []byte) error {
	if len(data) == 0 || len(data) > MaxFrame {
		return ErrUnavailable
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(data)))
	for _, p := range [][]byte{b[:], data} {
		n, e := w.Write(p)
		if e != nil || n != len(p) {
			return ErrUnavailable
		}
	}
	return nil
}

type Reader struct {
	life     context.Context
	config   Config
	scope    cihealth.HistoryScope
	garmRepo string
}

func New(life context.Context, c Config, source, garmRepo string) (*Reader, error) {
	if life == nil || life.Err() != nil || !c.Valid() || source == "" || garmRepo == "" {
		return nil, ErrUnavailable
	}
	return &Reader{life, c, cihealth.HistoryScope{Source: source, RepositoryID: c.RepositoryID, WorkflowID: c.WorkflowID}, garmRepo}, nil
}

// Refuse a mispointed socket before disclosing even scoped workflow locators.
// Pin the connected peer via the kernel, not the pathname owner after a dial.
func localPeer(conn net.Conn, expected uint32) bool {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, e := u.SyscallConn()
	if e != nil {
		return false
	}
	var good bool
	return raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		good = err == nil && cred.Uid == expected
	}) == nil && good
}
func fetch(ctx context.Context, req Request, p Pin, dst any) (net.Conn, error) {
	var d net.Dialer
	conn, e := d.DialContext(ctx, "unix", p.Socket)
	if e != nil {
		return nil, ErrUnavailable
	}
	if !localPeer(conn, p.PeerUID) {
		conn.Close()
		return nil, ErrUnavailable
	}
	return exchange(ctx, conn, req, p, dst)
}
func exchange(ctx context.Context, conn net.Conn, req Request, p Pin, dst any) (net.Conn, error) {
	accepted := false
	defer func() {
		if !accepted {
			conn.Close()
		}
	}()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return nil, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	b, _ := json.Marshal(req)
	if WriteFrame(conn, b) != nil {
		return nil, ErrUnavailable
	}
	raw, e := ReadFrame(conn, MaxFrame)
	if e != nil {
		return nil, ErrUnavailable
	}
	var reply Reply
	if !canonical(raw, &reply) || !ed25519.Verify(p.key(), SigningMessage(req, reply.Body), reply.Signature) || (!boundedBody(reply.Body) || !canonical(reply.Body, dst)) || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if !stop() || conn.SetDeadline(time.Time{}) != nil {
		return nil, ErrUnavailable
	}
	accepted = true
	return conn, nil
}

// Both signing owners hold a live, independently withdrawable enrollment.
// Any byte, EOF, failure, shutdown, or lease expiration invalidates both.
func watch(conn net.Conn, life context.Context, cancel context.CancelFunc) {
	stop := context.AfterFunc(life, func() { conn.Close() })
	go func() { var b [1]byte; _, _ = conn.Read(b[:]); cancel(); conn.Close(); stop() }()
}
func (r *Reader) ReadWorkflowSelection(ctx context.Context, at time.Time, targets []cihealthsource.HistoryExpectation) (context.Context, cihealth.WorkflowResourceSelection, error) {
	fail := func() (context.Context, cihealth.WorkflowResourceSelection, error) {
		return nil, cihealth.WorkflowResourceSelection{}, ErrUnavailable
	}
	if ctx == nil || ctx.Err() != nil || r.life.Err() != nil {
		return fail()
	}
	var target cihealthsource.HistoryExpectation
	for _, t := range targets {
		if t.Scope == r.scope {
			if target.Cursor.Revision != 0 {
				return fail()
			}
			target = t
		}
	}
	if target.Cursor.Revision <= 0 {
		return fail()
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	req := Request{Version: Version, Role: "metadata", Nonce: hex.EncodeToString(nonce[:]), AsOf: at.UTC(), Target: target}
	var m Metadata
	a, e := fetch(ctx, req, r.config.Metadata, &m)
	if e != nil {
		return fail()
	}
	success := false
	defer func() {
		if !success {
			a.Close()
		}
	}()
	req.Role = "capture"
	var c Capture
	b, e := fetch(ctx, req, r.config.Capture, &c)
	if e != nil {
		return fail()
	}
	defer func() {
		if !success {
			b.Close()
		}
	}()
	sel, e := r.review(ctx, target, at, m, c)
	if e != nil || ctx.Err() != nil || r.life.Err() != nil {
		return fail()
	}
	end := time.Now().Add(leaseLimit)
	lease, cancel := context.WithDeadline(r.life, end)
	watch(a, lease, cancel)
	watch(b, lease, cancel)
	success = true
	return lease, sel, nil
}
