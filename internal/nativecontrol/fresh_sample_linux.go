//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

const (
	freshSamplePath = "/v1/native/qualification/fresh-sample"
	freshVersion    = "native-original-sample/v1"
	freshBudget     = 2 * time.Second
	freshBodyBound  = 2048
	freshNonceBound = 128
	freshClockDrift = 10 * time.Millisecond
)

type freshSampleRequest struct {
	Version string                 `json:"version"`
	Nonce   string                 `json:"nonce"`
	Scope   jobcounters.FreshScope `json:"scope"`
}

type freshSampleReply struct {
	Request  freshSampleRequest        `json:"request"`
	Counters jobcounters.FreshCounters `json:"counters"`
}

// A controller-local enclosing bracket, not a job-window comparison. Never
// serialize these timestamps or convert historical owner timestamps to it.
type freshSample struct {
	from, to time.Time
	value    jobcounters.FreshCounters
}

type freshProtocol struct{ path, version string }

func ordinaryFreshProtocol() freshProtocol { return freshProtocol{freshSamplePath, freshVersion} }

type freshSampleReader struct {
	scope           jobcounters.FreshScope
	endpoint, owner string
	version         string
	client          *http.Client
	busy            sync.Mutex
}

// newFreshSampleOwner accepts only an already verified local Producer. It
// constructs a separate private server, never starts or registers it.
func newFreshSampleOwner(life context.Context, p *jobcounters.Producer, cfg *tls.Config, controller string) (*http.Server, error) {
	frozen, err := freezeFreshTLS(cfg)
	if err != nil || !hash(controller) || fingerprint(frozen) == controller {
		return nil, ErrControl
	}
	scope, err := p.FreshProbeScope(life)
	if err != nil || !validFreshScope(scope) {
		return nil, ErrControl
	}
	return newFreshProtocolServer(frozen, freshHandler(life, controller, scope, time.Now, p.ReadFreshProbe))
}

func newFreshProtocolServer(frozen *tls.Config, handler http.Handler) (*http.Server, error) {
	s, err := newServer(frozen, handler)
	if err != nil {
		return nil, ErrControl
	}
	s.SetKeepAlivesEnabled(false)
	s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout = freshBudget, freshBudget, freshBudget
	return s, nil
}

// Private split for actual mTLS transport tests. A real owner construction
// never takes a callback that supplies fabricated measurements.
func freshHandler(life context.Context, controller string, scope jobcounters.FreshScope, now func() time.Time, read func(context.Context, jobcounters.FreshScope) (jobcounters.FreshCounters, error)) http.Handler {
	return freshProtocolHandler(ordinaryFreshProtocol(), life, controller, scope, now, read)
}

func freshProtocolHandler(protocol freshProtocol, life context.Context, controller string, scope jobcounters.FreshScope, now func() time.Time, read func(context.Context, jobcounters.FreshScope) (jobcounters.FreshCounters, error)) http.Handler {
	var mu sync.Mutex
	// One endpoint per already-reviewed producer is a future composition
	// invariant. The finite nonce ledger never claims cross-process replay.
	used := make(map[string]struct{})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fail := func() { http.Error(w, "sample unavailable", http.StatusConflict) }
		if r.URL.Path != protocol.path || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
			!peer(r.TLS, controller) || read == nil || !mu.TryLock() {
			fail()
			return
		}
		defer mu.Unlock()
		parent := r.Context()
		window, ok := newFreshWindow(now(), parent, life)
		if !ok {
			fail()
			return
		}
		ctx, cancel := context.WithDeadline(parent, window.until)
		defer cancel()
		unbind := context.AfterFunc(life, cancel)
		defer unbind()
		current := func() bool { return window.active(now(), parent, life, ctx) }
		var req freshSampleRequest
		if !current() || !readFreshMessage(r.Body, &req) || req.Version != protocol.version ||
			!hash(req.Nonce) || req.Scope != scope || !current() {
			fail()
			return
		}
		if _, replay := used[req.Nonce]; replay || len(used) >= freshNonceBound {
			fail()
			return
		}
		used[req.Nonce] = struct{}{} // Also burn failed or lost attempts.
		if !current() {
			fail()
			return
		}
		p, err := read(ctx, scope)
		if err != nil || !current() || (p.CPU == nil && p.RAM == nil) {
			fail()
			return
		}
		raw, err := json.Marshal(freshSampleReply{req, p})
		if err != nil || len(raw) > freshBodyBound || !current() {
			fail()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
}

func newFreshSampleReader(endpoint string, cfg *tls.Config, owner, controller string, scope jobcounters.FreshScope) (*freshSampleReader, error) {
	return newFreshProtocolReader(ordinaryFreshProtocol(), endpoint, cfg, owner, controller, scope)
}

func newFreshProtocolReader(protocol freshProtocol, endpoint string, cfg *tls.Config, owner, controller string, scope jobcounters.FreshScope) (*freshSampleReader, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		!hash(owner) || !hash(controller) || owner == controller || !validFreshScope(scope) ||
		cfg == nil || cfg.RootCAs == nil || (cfg.ServerName != "" && cfg.ServerName != u.Hostname()) {
		return nil, ErrControl
	}
	frozen, err := freezeFreshTLS(cfg)
	if err != nil || fingerprint(frozen) != controller {
		return nil, ErrControl
	}
	frozen.RootCAs = cfg.RootCAs.Clone()
	frozen.ServerName = u.Hostname()
	frozen.NextProtos = []string{"http/1.1"}
	frozen.VerifyConnection = func(s tls.ConnectionState) error {
		if !verifiedLeaf(&s, owner) {
			return ErrControl
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig: frozen, DisableKeepAlives: true, DisableCompression: true,
		DialContext:         (&net.Dialer{Timeout: freshBudget}).DialContext,
		TLSHandshakeTimeout: freshBudget, ResponseHeaderTimeout: freshBudget, MaxResponseHeaderBytes: 16 << 10,
	}
	u.Path = protocol.path
	client := &http.Client{Transport: transport, Timeout: freshBudget,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrControl }}
	return &freshSampleReader{scope: scope, endpoint: u.String(), owner: owner, version: protocol.version, client: client}, nil
}

// Copy the sole presented DER chain (and rebuild its parsed leaf) so changes
// to caller configuration cannot change the selected identity. The trusted
// signer stays opaque. Neither role can reuse a previous TLS session.
func freezeFreshTLS(c *tls.Config) (*tls.Config, error) {
	if c == nil || !hash(fingerprint(c)) || len(c.NameToCertificate) != 0 ||
		c.GetCertificate != nil || c.GetConfigForClient != nil || c.GetClientCertificate != nil ||
		c.VerifyConnection != nil || c.VerifyPeerCertificate != nil || c.InsecureSkipVerify ||
		c.MinVersion > tls.VersionTLS13 || (c.MaxVersion != 0 && c.MaxVersion < tls.VersionTLS13) {
		return nil, ErrControl
	}
	cloneDER := func(in [][]byte) [][]byte {
		out := make([][]byte, len(in))
		for i, der := range in {
			out[i] = bytes.Clone(der)
		}
		return out
	}
	cert := c.Certificates[0]
	cert.Certificate = cloneDER(cert.Certificate)
	cert.OCSPStaple = bytes.Clone(cert.OCSPStaple)
	cert.SignedCertificateTimestamps = cloneDER(cert.SignedCertificateTimestamps)
	cert.SupportedSignatureAlgorithms = slices.Clone(cert.SupportedSignatureAlgorithms)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || cert.PrivateKey == nil {
		return nil, ErrControl
	}
	cert.Leaf = leaf
	out := c.Clone()
	out.Certificates = []tls.Certificate{cert}
	out.NameToCertificate, out.ClientSessionCache = nil, nil
	out.SessionTicketsDisabled = true
	out.WrapSession, out.UnwrapSession = nil, nil
	out.Time, out.KeyLogWriter = nil, nil
	out.MinVersion, out.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	return out, nil
}

func (c *freshSampleReader) read(ctx context.Context) (freshSample, error) {
	return c.readAt(ctx, time.Now)
}

func (c *freshSampleReader) readAt(parent context.Context, now func() time.Time) (freshSample, error) {
	var none freshSample
	if c == nil || c.client == nil || !c.busy.TryLock() {
		return none, ErrControl
	}
	defer c.busy.Unlock()
	window, ok := newFreshWindow(now(), parent)
	if !ok {
		return none, ErrControl
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return none, ErrControl
	}
	ask := freshSampleRequest{c.version, hex.EncodeToString(random[:]), c.scope}
	body, err := json.Marshal(ask)
	if err != nil || len(body) > freshBodyBound {
		return none, ErrControl
	}
	ctx, cancel := context.WithDeadline(parent, window.until)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return none, ErrControl
	}
	req.GetBody = nil // No request replay on transport or redirect.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	from := now()
	if !window.active(from, parent, ctx) {
		return none, ErrControl
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return none, ErrControl
	}
	defer resp.Body.Close()
	var reply freshSampleReply
	if !peer(resp.TLS, c.owner) || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" ||
		!readFreshMessage(resp.Body, &reply) || reply.Request != ask ||
		(reply.Counters.CPU == nil && reply.Counters.RAM == nil) {
		return none, ErrControl
	}
	to := now()
	if !window.active(to, parent, ctx) || !validFreshBracket(from, to) {
		return none, ErrControl
	}
	return freshSample{from, to, reply.Counters}, nil
}

type freshWindow struct{ began, until time.Time }

// Map earlier inherited deadlines to the same local monotonic clock as the
// sample. Also check the actual inherited Deadline and Err at every boundary.
func newFreshWindow(at time.Time, contexts ...context.Context) (freshWindow, bool) {
	w := freshWindow{at, at.Add(freshBudget)}
	if at == at.Round(0) {
		return freshWindow{}, false
	}
	for _, c := range contexts {
		if c == nil || c.Err() != nil {
			return freshWindow{}, false
		}
		if d, ok := c.Deadline(); ok {
			if !at.Before(d) {
				return freshWindow{}, false
			}
			if left := d.Sub(at); left < w.until.Sub(at) {
				w.until = at.Add(left)
			}
		}
	}
	return w, true
}

func (w freshWindow) active(at time.Time, contexts ...context.Context) bool {
	if at == at.Round(0) || at.Before(w.began) || !at.Before(w.until) ||
		(at.Sub(w.began) != 0 && !validFreshBracket(w.began, at)) {
		return false
	}
	for _, c := range contexts {
		if c == nil || c.Err() != nil {
			return false
		}
		if d, ok := c.Deadline(); ok && !at.Before(d) {
			return false
		}
	}
	return true
}

func validFreshBracket(from, to time.Time) bool {
	elapsed := to.Sub(from)
	wall := to.Round(0).Sub(from.Round(0)) // Discontinuity guard only.
	skew := wall - elapsed
	return elapsed > 0 && elapsed <= freshBudget && wall > 0 && wall <= freshBudget &&
		skew >= -freshClockDrift && skew <= freshClockDrift &&
		from != from.Round(0) && to != to.Round(0)
}

func validFreshScope(s jobcounters.FreshScope) bool {
	a := s.Job.Attempt
	return a.Source != "" && len(a.Source) <= 256 && !strings.ContainsAny(a.Source, "\x00\r\n") &&
		a.RepositoryID > 0 && a.WorkflowID > 0 && a.RunID > 0 && a.Attempt > 0 &&
		s.Job.JobID > 0 && s.RunnerID > 0 && hash(s.Fingerprint)
}

func readFreshMessage(r io.Reader, target any) bool {
	raw, err := io.ReadAll(io.LimitReader(r, freshBodyBound+1))
	if err != nil || len(raw) > freshBodyBound || decodeCanonical(raw, target) != nil {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && bytes.Equal(raw, canonical)
}
