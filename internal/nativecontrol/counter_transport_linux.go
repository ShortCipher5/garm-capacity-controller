//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	counterWindowVersion    = "native-counter-window/v1"
	counterWindowBudget     = 5 * time.Second
	counterWindowReqBound   = 4096
	counterWindowReplyBound = 1 << 20
	counterWindowMaxPoints  = cihealth.NativeOwnerCounterPointLimit
)

// CounterWindowRequest identifies one exact original native allocation and the
// sealed GitHub job endpoints for which the controller is requesting the
// owner's locally held provisional counter window. No runner name, PID, or
// path is accepted; the owner matches strictly by (DomainID, PolicyDigest,
// PermitID, ResourceID).
type CounterWindowRequest struct {
	Version      string    `json:"version"`
	Nonce        string    `json:"nonce"`
	DomainID     string    `json:"domain_id"`
	PolicyDigest string    `json:"policy_digest"`
	PermitID     string    `json:"permit_id"`
	ResourceID   string    `json:"resource_id"`
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
}

// CounterWindowPoint is one bounded cgroup v2 sample read by the host-domain
// owner while holding the original workload descriptor. Nil pointers mean
// unavailable; measured zero remains &0. Disk counters appear only when the
// owner bound the exact original allocation to its own block device; the used
// gauge is that runner's occupied filesystem bytes, never host free space.
type CounterWindowPoint struct {
	Before         time.Time `json:"before"`
	After          time.Time `json:"after"`
	CPUNanos       *uint64   `json:"cpu_ns,omitempty"`
	MemoryBytes    *uint64   `json:"ram_bytes,omitempty"`
	DiskReadBytes  *uint64   `json:"disk_read_bytes,omitempty"`
	DiskWriteBytes *uint64   `json:"disk_write_bytes,omitempty"`
	DiskUsedBytes  *uint64   `json:"disk_used_bytes,omitempty"`
}

// CounterWindowResponse is the owner's authenticated, nonce-bound counter
// window for one exact original allocation. It carries no host paths, PIDs, or
// descriptors, and grants no publication authority on its own: the controller
// must independently join it to the original ledger registration, sealed
// GitHub completion, and live GARM registration before reduction.
type CounterWindowResponse struct {
	Request              CounterWindowRequest            `json:"request"`
	OwnerEpoch           string                          `json:"owner_epoch"`
	Runtime              cihealth.StockRunnerIncarnation `json:"runtime"`
	InstanceCreatedAt    time.Time                       `json:"instance_created_at"`
	AllocationObservedAt time.Time                       `json:"allocation_observed_at"`
	OpeningObservedAt    time.Time                       `json:"opening_observed_at"`
	ClosingObservedAt    time.Time                       `json:"closing_observed_at"`
	DiskDevice           string                          `json:"disk_device,omitempty"`
	Points               []CounterWindowPoint            `json:"points"`
}

func counterWindowPath(permit string) string {
	return "/v1/native/executions/" + permit + "/counter-window"
}

func (b *ownerCounterBridge) serveCounterWindow(w http.ResponseWriter, r *http.Request) bool {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/native/"), "/")
	if len(parts) != 3 || parts[0] != "executions" || parts[2] != "counter-window" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	fail := func() { http.Error(w, "counter window unavailable", http.StatusConflict) }
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || !permitID(parts[1]) {
		http.Error(w, "canonical POST required", http.StatusBadRequest)
		return true
	}
	if !b.current() || !b.reqMu.TryLock() {
		fail()
		return true
	}
	defer b.reqMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), counterWindowBudget)
	defer cancel()

	raw, err := io.ReadAll(io.LimitReader(r.Body, counterWindowReqBound+1))
	var req CounterWindowRequest
	if err != nil || len(raw) == 0 || len(raw) > counterWindowReqBound || decodeCanonical(raw, &req) != nil {
		http.Error(w, "invalid counter window request", http.StatusBadRequest)
		return true
	}
	if req.Version != counterWindowVersion || !hash(req.Nonce) ||
		req.DomainID != b.domainID || req.PolicyDigest != b.policyDigest ||
		req.PermitID != parts[1] || req.ResourceID == "" ||
		req.StartedAt.IsZero() || !req.EndedAt.After(req.StartedAt) ||
		req.EndedAt.Sub(req.StartedAt) > cihealth.MaxJobResourceWindow {
		fail()
		return true
	}
	req.StartedAt = req.StartedAt.UTC()
	req.EndedAt = req.EndedAt.UTC()

	b.mu.Lock()
	if _, replay := b.nonces[req.Nonce]; replay || len(b.nonces) >= freshNonceBound || !b.current() {
		b.mu.Unlock()
		fail()
		return true
	}
	b.nonces[req.Nonce] = struct{}{}
	entry := b.entries[req.PermitID]
	b.mu.Unlock()

	if entry == nil || entry.revoked.Load() || entry.resourceID != req.ResourceID ||
		entry.provisional == nil || entry.held == nil || !entry.held.Current() {
		fail()
		return true
	}

	window, err := entry.provisional.SnapshotWindow(ctx, req.StartedAt, req.EndedAt)
	if err != nil || !b.current() || entry.revoked.Load() || !entry.held.Current() ||
		len(window.Points) > counterWindowMaxPoints {
		fail()
		return true
	}

	points := make([]CounterWindowPoint, 0, len(window.Points))
	for _, pt := range window.Points {
		if window.DiskDevice == "" && (pt.DiskReadBytes != nil || pt.DiskWriteBytes != nil || pt.DiskUsedBytes != nil) {
			fail()
			return true
		}
		points = append(points, CounterWindowPoint{
			Before:         pt.Before.UTC(),
			After:          pt.After.UTC(),
			CPUNanos:       pt.CPUNanos,
			MemoryBytes:    pt.MemoryBytes,
			DiskReadBytes:  pt.DiskReadBytes,
			DiskWriteBytes: pt.DiskWriteBytes,
			DiskUsedBytes:  pt.DiskUsedBytes,
		})
	}
	reply := CounterWindowResponse{
		Request:              req,
		OwnerEpoch:           b.epochDigest,
		Runtime:              window.Runtime,
		InstanceCreatedAt:    window.InstanceCreatedAt.UTC(),
		AllocationObservedAt: window.AllocationObservedAt.UTC(),
		OpeningObservedAt:    window.OpeningObservedAt.UTC(),
		ClosingObservedAt:    window.ClosingObservedAt.UTC(),
		DiskDevice:           window.DiskDevice,
		Points:               points,
	}
	encoded, err := json.Marshal(reply)
	if err != nil || len(encoded) > counterWindowReplyBound || !b.current() || entry.revoked.Load() || !entry.held.Current() {
		fail()
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
	return true
}

// CounterWindowClient is the controller-side pinned mTLS client for reading an
// authenticated host-domain owner's locally held provisional counter window.
type CounterWindowClient struct {
	domainID     string
	policyDigest string
	endpoint     string
	ownerLeaf    string
	ownerEpoch   string
	ownerScope   string
	client       *http.Client
	busy         sync.Mutex
}

// NewCounterWindowClient constructs a strictly pinned TLS 1.3 client from an
// already-reviewed nativeidentity.Configuration (same trust anchor used by
// ObserveProtectedJournal).
func NewCounterWindowClient(cfg nativeidentity.Configuration) (*CounterWindowClient, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") ||
		!hash(cfg.DomainID) || !hash(cfg.PolicyDigest) ||
		!hash(cfg.OwnerServerLeaf) || !hash(cfg.OwnerClientLeaf) ||
		cfg.OwnerServerLeaf == cfg.OwnerClientLeaf ||
		cfg.TLS == nil || cfg.TLS.RootCAs == nil ||
		(cfg.TLS.ServerName != "" && cfg.TLS.ServerName != u.Hostname()) {
		return nil, ErrControl
	}
	if cfg.ExpectedOwnerEpoch != "" || cfg.ExpectedOwnerScope != "" {
		if !retirementArmedPin(cfg.ExpectedOwnerEpoch) || !retirementArmedPin(cfg.ExpectedOwnerScope) {
			return nil, ErrControl
		}
	}
	frozen, err := freezeFreshTLS(cfg.TLS)
	if err != nil || fingerprint(frozen) != cfg.OwnerClientLeaf {
		return nil, ErrControl
	}
	frozen.RootCAs = cfg.TLS.RootCAs.Clone()
	frozen.ServerName = u.Hostname()
	frozen.NextProtos = []string{"http/1.1"}
	frozen.VerifyConnection = func(s tls.ConnectionState) error {
		if !verifiedLeaf(&s, cfg.OwnerServerLeaf) {
			return ErrControl
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:        frozen,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		DialContext:            (&net.Dialer{Timeout: counterWindowBudget}).DialContext,
		TLSHandshakeTimeout:    counterWindowBudget,
		ResponseHeaderTimeout:  counterWindowBudget,
		MaxResponseHeaderBytes: 16 << 10,
	}
	u.Path = ""
	client := &http.Client{
		Transport:     transport,
		Timeout:       counterWindowBudget,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrControl },
	}
	return &CounterWindowClient{
		domainID:     cfg.DomainID,
		policyDigest: cfg.PolicyDigest,
		endpoint:     strings.TrimRight(u.String(), "/"),
		ownerLeaf:    cfg.OwnerServerLeaf,
		ownerEpoch:   cfg.ExpectedOwnerEpoch,
		ownerScope:   cfg.ExpectedOwnerScope,
		client:       client,
	}, nil
}

// ReadCounterWindow fetches the owner's authenticated counter window for one
// exact original allocation and sealed job interval. Nonce matching, TLS peer
// pinning, bounds, monotonic timestamps, and CPU non-decrease are verified
// before returning.
func (c *CounterWindowClient) ReadCounterWindow(ctx context.Context, permit, resourceID string, startedAt, endedAt time.Time) (CounterWindowResponse, error) {
	var none CounterWindowResponse
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil ||
		!permitID(permit) || resourceID == "" ||
		startedAt.IsZero() || !endedAt.After(startedAt) ||
		endedAt.Sub(startedAt) > cihealth.MaxJobResourceWindow {
		return none, ErrControl
	}
	if !c.busy.TryLock() {
		return none, ErrControl
	}
	defer c.busy.Unlock()

	var nonceRaw [32]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		return none, ErrControl
	}
	reqPayload := CounterWindowRequest{
		Version:      counterWindowVersion,
		Nonce:        hex.EncodeToString(nonceRaw[:]),
		DomainID:     c.domainID,
		PolicyDigest: c.policyDigest,
		PermitID:     permit,
		ResourceID:   resourceID,
		StartedAt:    startedAt.UTC(),
		EndedAt:      endedAt.UTC(),
	}
	body, err := json.Marshal(reqPayload)
	if err != nil || len(body) > counterWindowReqBound {
		return none, ErrControl
	}
	callCtx, cancel := context.WithTimeout(ctx, counterWindowBudget)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint+counterWindowPath(permit), bytes.NewReader(body))
	if err != nil {
		return none, ErrControl
	}
	httpReq.GetBody = nil
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.ownerEpoch != "" {
		httpReq.Header.Set(nativeidentity.OwnerEpochHeader, c.ownerEpoch)
		httpReq.Header.Set(nativeidentity.OwnerEpochScopeHeader, c.ownerScope)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return none, ErrControl
	}
	defer resp.Body.Close()
	if !peer(resp.TLS, c.ownerLeaf) || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		return none, ErrControl
	}
	if c.ownerEpoch != "" {
		epoch, scope := resp.Header.Values(nativeidentity.OwnerEpochHeader), resp.Header.Values(nativeidentity.OwnerEpochScopeHeader)
		if len(epoch) != 1 || epoch[0] != c.ownerEpoch || len(scope) != 1 || scope[0] != c.ownerScope {
			return none, ErrControl
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, counterWindowReplyBound+1))
	if err != nil || len(raw) == 0 || len(raw) > counterWindowReplyBound {
		return none, ErrControl
	}
	var reply CounterWindowResponse
	if decodeCanonical(raw, &reply) != nil {
		return none, ErrControl
	}
	if !validCounterWindowResponse(reply, reqPayload, time.Now().UTC()) {
		return none, ErrControl
	}
	return reply, nil
}

func validCounterWindowResponse(reply CounterWindowResponse, want CounterWindowRequest, now time.Time) bool {
	if reply.Request.Version != want.Version || reply.Request.Nonce != want.Nonce ||
		reply.Request.DomainID != want.DomainID || reply.Request.PolicyDigest != want.PolicyDigest ||
		reply.Request.PermitID != want.PermitID || reply.Request.ResourceID != want.ResourceID ||
		!reply.Request.StartedAt.Equal(want.StartedAt) || !reply.Request.EndedAt.Equal(want.EndedAt) {
		return false
	}
	if !hash(reply.OwnerEpoch) || len(reply.Points) > counterWindowMaxPoints {
		return false
	}
	r := reply.Runtime
	if !hash(r.PeerFingerprint) || r.Member == "" || r.Project == "" || r.InstanceName == "" ||
		r.UUID != want.ResourceID || r.Generation == "" || r.BootID == "" ||
		r.ProcessStartTicks == 0 || r.StartedAt.IsZero() {
		return false
	}
	if reply.InstanceCreatedAt.IsZero() || reply.AllocationObservedAt.IsZero() ||
		reply.InstanceCreatedAt.After(r.StartedAt.UTC()) ||
		reply.AllocationObservedAt.Before(reply.InstanceCreatedAt) ||
		reply.AllocationObservedAt.After(now) {
		return false
	}
	if reply.OpeningObservedAt.IsZero() || reply.ClosingObservedAt.IsZero() ||
		reply.OpeningObservedAt.After(want.StartedAt) ||
		want.StartedAt.Sub(reply.OpeningObservedAt) > cihealth.MaxJobResourceGap ||
		reply.ClosingObservedAt.Before(want.EndedAt) ||
		reply.ClosingObservedAt.Sub(want.EndedAt) > cihealth.MaxJobResourceGap ||
		reply.ClosingObservedAt.After(now) {
		return false
	}
	if reply.DiskDevice != "" && !validCounterDiskDevice(reply.DiskDevice) {
		return false
	}
	var lastAfter time.Time
	var lastCPU, lastRead, lastWrite uint64
	hasCPU, hasRead, hasWrite := false, false, false
	for _, pt := range reply.Points {
		if pt.Before.IsZero() || pt.After.IsZero() || pt.After.Before(pt.Before) ||
			pt.Before.Before(want.StartedAt) || pt.After.After(want.EndedAt) ||
			pt.After.Sub(pt.Before) > cihealth.MaxJobResourceGap ||
			(pt.CPUNanos == nil && pt.MemoryBytes == nil && pt.DiskReadBytes == nil && pt.DiskWriteBytes == nil && pt.DiskUsedBytes == nil) {
			return false
		}
		if reply.DiskDevice == "" {
			if pt.DiskReadBytes != nil || pt.DiskWriteBytes != nil || pt.DiskUsedBytes != nil {
				return false
			}
		} else if pt.DiskUsedBytes == nil {
			return false
		}
		if !lastAfter.IsZero() && !pt.After.After(lastAfter) {
			return false
		}
		if pt.CPUNanos != nil {
			if hasCPU && *pt.CPUNanos < lastCPU {
				return false
			}
			lastCPU, hasCPU = *pt.CPUNanos, true
		}
		if pt.DiskReadBytes != nil {
			if hasRead && *pt.DiskReadBytes < lastRead {
				return false
			}
			lastRead, hasRead = *pt.DiskReadBytes, true
		}
		if pt.DiskWriteBytes != nil {
			if hasWrite && *pt.DiskWriteBytes < lastWrite {
				return false
			}
			lastWrite, hasWrite = *pt.DiskWriteBytes, true
		}
		lastAfter = pt.After
	}
	return true
}

func validCounterDiskDevice(s string) bool {
	major, minor, ok := strings.Cut(s, ":")
	if !ok || major == "" || minor == "" || len(major) > 10 || len(minor) > 10 ||
		(len(major) > 1 && major[0] == '0') || (len(minor) > 1 && minor[0] == '0') {
		return false
	}
	for _, part := range []string{major, minor} {
		for i := range len(part) {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
	}
	return true
}
