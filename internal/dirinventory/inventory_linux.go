//go:build linux

// Package dirinventory carries read-only physical observations from a
// separately enrolled host. The writer must independently join each physical
// original to its own charge before it can publish a complete reconciliation.
package dirinventory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

var ErrIncomplete = errors.New("guarded host inventory incomplete")

const Path = "/v1/guarded-host-inventory"
const RecoveryRosterHeader = "X-Garm-Recovery-Roster"
const limit = 2 << 20

type Instance struct {
	Name       string `json:"name"`
	ResourceID string `json:"resource_id"`
	Running    bool   `json:"running"`
}
type Operation struct {
	ID        string   `json:"id"`
	Status    int      `json:"status"`
	Instances []string `json:"instances"`
}
type Generation struct {
	OriginalSHA256 string                       `json:"original_sha256,omitempty"`
	DeleteClaim    string                       `json:"delete_claim,omitempty"`
	DeleteID       string                       `json:"delete_id,omitempty"`
	Allocation     nativeidentity.DirAllocation `json:"allocation"`
	State          string                       `json:"state"`
	Instances      []Instance                   `json:"instances"`
	Operations     []Operation                  `json:"operations"`
}
type Observation struct {
	Host                  string       `json:"host"`
	HostIdentitySHA256    string       `json:"host_identity_sha256"`
	BootID                string       `json:"boot_id"`
	Generations           []Generation `json:"generations"`
	ObservedAt            time.Time    `json:"-"`
	RecoveryRosterSHA256  string       `json:"recovery_roster_sha256,omitempty"`
	RecoveryProcessSHA256 string       `json:"recovery_process_sha256,omitempty"`
}

func digest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
func uuid(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	flat := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(flat)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == flat && flat != strings.Repeat("0", 32)
}
func (o Observation) Complete() bool {
	if o.Host == "" || !digest(o.HostIdentitySHA256) || !uuid(o.BootID) || o.Generations == nil || len(o.Generations) > 128 {
		return false
	}
	if o.RecoveryRosterSHA256 != "" || o.RecoveryProcessSHA256 != "" {
		if !digest(o.RecoveryRosterSHA256) || !digest(o.RecoveryProcessSHA256) ||
			o.RecoveryRosterSHA256 == o.RecoveryProcessSHA256 || len(o.Generations) != 0 {
			return false
		}
	}
	seen := map[string]bool{}
	for _, g := range o.Generations {
		a := g.Allocation
		if !a.Valid() || !a.Staged() || a.Host != o.Host || a.BootID != o.BootID || seen[a.ID] || g.Instances == nil || g.Operations == nil || len(g.Instances) > 1 || len(g.Operations) > 128 {
			return false
		}
		seen[a.ID] = true
		if g.State != "withdrawn" && (g.OriginalSHA256 != "" || g.DeleteClaim != "" || g.DeleteID != "") {
			return false
		}
		switch g.State {
		case "withdrawn":
			if !digest(g.OriginalSHA256) || !digest(g.DeleteClaim) || !uuid(g.DeleteID) {
				return false
			}
			fallthrough
		case "retired":
			if len(g.Instances) != 0 || len(g.Operations) != 0 {
				return false
			}
		case "allocated":
		default:
			return false
		}
		for _, i := range g.Instances {
			if i.Name == "" || !uuid(i.ResourceID) {
				return false
			}
		}
		ops := map[string]bool{}
		for _, op := range g.Operations {
			if !uuid(op.ID) || ops[op.ID] || op.Status < 100 || op.Status > 999 || op.Instances == nil || len(op.Instances) > 1 {
				return false
			}
			ops[op.ID] = true
		}
	}
	return true
}

type ClientConfig struct {
	Endpoint           string               `json:"endpoint"`
	ServerSPKI         string               `json:"server_spki_sha256"`
	TLS                securefiles.TLSFiles `json:"tls"`
	Host               string               `json:"host"`
	HostIdentitySHA256 string               `json:"host_identity_sha256"`
}
type Client struct {
	cfg       ClientConfig
	http      *http.Client
	transport *http.Transport
}

func (c ClientConfig) Open() (*Client, error) {
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return nil, err
	}
	return NewClient(c, trust)
}
func NewClient(c ClientConfig, trust *tls.Config) (*Client, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || c.Host == "" || !digest(c.HostIdentitySHA256) || !digest(c.ServerSPKI) {
		return nil, ErrIncomplete
	}
	pin, err := securefiles.WithServerKeyPin(trust, c.ServerSPKI)
	if err != nil {
		return nil, err
	}
	pin.MinVersion = tls.VersionTLS13
	pin.MaxVersion = tls.VersionTLS13
	t := &http.Transport{TLSClientConfig: pin, DisableKeepAlives: true}
	return &Client{c, &http.Client{Transport: t, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, t}, nil
}
func (c *Client) Close() { c.transport.CloseIdleConnections() }

type envelope struct {
	Challenge   string      `json:"challenge"`
	Observation Observation `json:"observation"`
}

func (c *Client) Inventory(ctx context.Context) (Observation, error) {
	o, _, err := c.InventoryEvidence(ctx)
	return o, err
}

// InventoryEvidence retains the exact successful challenge bytes for an
// independent installed witness. A failed challenge never returns evidence.
func (c *Client) InventoryEvidence(ctx context.Context) (Observation, []byte, error) {
	return c.inventoryEvidence(ctx, "")
}

func (c *Client) inventoryEvidence(ctx context.Context, recovery string) (Observation, []byte, error) {
	var zero Observation
	if ctx == nil || c == nil || recovery != "" && !digest(recovery) {
		return zero, nil, ErrIncomplete
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return zero, nil, err
	}
	chal := hex.EncodeToString(nonce[:])
	at := time.Now().UTC()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.cfg.Endpoint, "/")+Path, nil)
	if err != nil {
		return zero, nil, err
	}
	r.Header.Set("X-Garm-Inventory-Challenge", chal)
	if recovery != "" {
		r.Header.Set(RecoveryRosterHeader, recovery)
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return zero, nil, ErrIncomplete
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit || resp.StatusCode != 200 {
		return zero, nil, ErrIncomplete
	}
	var out envelope
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.Challenge != chal || out.Observation.Host != c.cfg.Host || out.Observation.HostIdentitySHA256 != c.cfg.HostIdentitySHA256 || out.Observation.RecoveryRosterSHA256 != recovery || !out.Observation.Complete() {
		return zero, nil, ErrIncomplete
	}
	out.Observation.ObservedAt = at
	return out.Observation, b, nil
}
func Handler(readerLeaf string, read func(context.Context) (Observation, error)) (http.Handler, error) {
	return inventoryHandler(readerLeaf, "", read)
}

// RecoveryHandler serves only explicitly challenge-bound supplemental
// observations. An unmodified legacy reader cannot accidentally accept one.
func RecoveryHandler(readerLeaf, recovery string, read func(context.Context) (Observation, error)) (http.Handler, error) {
	if !digest(recovery) {
		return nil, ErrIncomplete
	}
	return inventoryHandler(readerLeaf, recovery, read)
}

func inventoryHandler(readerLeaf, recovery string, read func(context.Context) (Observation, error)) (http.Handler, error) {
	if !digest(readerLeaf) || read == nil {
		return nil, ErrIncomplete
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Method != http.MethodGet || r.URL.Path != Path || r.URL.RawQuery != "" || r.URL.RawPath != "" {
			w.WriteHeader(403)
			return
		}
		h := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		chal := r.Header.Get("X-Garm-Inventory-Challenge")
		headers := r.Header.Values(RecoveryRosterHeader)
		if hex.EncodeToString(h[:]) != readerLeaf || !digest(chal) ||
			(recovery == "" && len(headers) != 0 || recovery != "" && (len(headers) != 1 || headers[0] != recovery)) {
			w.WriteHeader(403)
			return
		}
		result, err := read(r.Context())
		if err != nil || result.RecoveryRosterSHA256 != recovery || !result.Complete() {
			w.WriteHeader(409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(envelope{chal, result})
	}), nil
}
