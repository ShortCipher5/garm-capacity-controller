//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

const RouteExclusionStatus = "/v1/exclusion/status"

// GenerationFenceChecker verifies that the enrolled owner generation has not
// been superseded at the independent generation fence.
type GenerationFenceChecker interface {
	VerifyCurrent(context.Context, nativeidentity.DirAllocation) error
}

// ExclusionEnrollment immutably binds one independent storage exclusion
// authority to an exact host, boot, policy generation, policy digest,
// allocation, owner generation, and storage identity.
type ExclusionEnrollment struct {
	Allocation       nativeidentity.DirAllocation        `json:"allocation"`
	Paths            remotedisktelemetry.GuardedDirPaths `json:"paths"`
	PolicyGeneration uint64                              `json:"policy_generation"`
	PolicySHA256     string                              `json:"exclusion_policy_sha256"`
}

func (e ExclusionEnrollment) Valid() bool {
	return e.Allocation.Valid() && e.Paths.Digest() != "" &&
		filepath.Dir(e.Paths.BackingFile) == e.Paths.BackingDirectory &&
		e.PolicyGeneration > 0 && validHash(e.PolicySHA256)
}

type exclusionLeaseJournal struct {
	Host             string    `json:"host"`
	BootID           string    `json:"boot_id"`
	PolicyGeneration uint64    `json:"policy_generation"`
	PolicySHA256     string    `json:"exclusion_policy_sha256"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	OwnerIncarnation string    `json:"owner_incarnation"`
	PathsSHA256      string    `json:"paths_sha256"`
	LoopIndex        uint32    `json:"loop_index"`
	DiskSequence     uint64    `json:"disk_sequence"`
	DMUUID           string    `json:"dm_uuid,omitempty"`
	DMDiskSequence   uint64    `json:"dm_disk_sequence,omitempty"`
	FirstLeasedAt    time.Time `json:"first_leased_at"`
}

type exclusionRetireJournal struct {
	Host             string    `json:"host"`
	BootID           string    `json:"boot_id"`
	PolicyGeneration uint64    `json:"policy_generation"`
	PolicySHA256     string    `json:"exclusion_policy_sha256"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	OwnerIncarnation string    `json:"owner_incarnation"`
	PathsSHA256      string    `json:"paths_sha256"`
	LoopIndex        uint32    `json:"loop_index"`
	DiskSequence     uint64    `json:"disk_sequence"`
	DMUUID           string    `json:"dm_uuid,omitempty"`
	DMDiskSequence   uint64    `json:"dm_disk_sequence,omitempty"`
	OriginalSHA256   string    `json:"original_sha256"`
	DeleteClaim      string    `json:"delete_claim"`
	DeleteOperation  string    `json:"delete_operation"`
	ProcessRecord    string    `json:"process_record_sha256"`
	AuthorizedAt     time.Time `json:"authorized_at"`
}

type exclusionBreakJournal struct {
	Reason           string    `json:"reason"`
	Operation        string    `json:"operation"`
	Host             string    `json:"host"`
	BootID           string    `json:"boot_id"`
	PolicyGeneration uint64    `json:"policy_generation"`
	PolicySHA256     string    `json:"exclusion_policy_sha256"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	OwnerIncarnation string    `json:"owner_incarnation"`
	BrokenAt         time.Time `json:"broken_at"`
}

// ExclusionStatus reports the durable state and any hold reason for the
// independent storage exclusion authority.
type ExclusionStatus struct {
	State                     string `json:"state"`
	HoldReason                string `json:"hold_reason,omitempty"`
	Host                      string `json:"host"`
	BootID                    string `json:"boot_id"`
	PolicyGeneration          uint64 `json:"policy_generation"`
	PolicySHA256              string `json:"exclusion_policy_sha256"`
	AllocationSHA256          string `json:"allocation_sha256"`
	OwnerIncarnation          string `json:"owner_incarnation"`
	LoopIndex                 uint32 `json:"loop_index"`
	DiskSequence              uint64 `json:"disk_sequence"`
	DMUUID                    string `json:"dm_uuid,omitempty"`
	DMDiskSequence            uint64 `json:"dm_disk_sequence,omitempty"`
	LeaseIssued               bool   `json:"lease_issued"`
	AuthorizedDeleteOperation string `json:"authorized_delete_operation,omitempty"`
}

// ExclusionAuthority is the separately administered, separately keyed host
// exclusion and policy-continuity authority. Its signing seed and durable state
// live outside the controller rollback domain and outside the custodian/owner
// trust domains.
type ExclusionAuthority struct {
	mu         sync.Mutex
	enrollment ExclusionEnrollment
	directory  string
	ownerKey   ed25519.PublicKey
	custodian  ed25519.PublicKey
	signing    ed25519.PrivateKey
	platform   platformFence
	fence      GenerationFenceChecker
	bootID     func() string
	now        func() time.Time
}

// ProvisionExclusion writes the immutable exclusion authority enrollment once
// into a root-only 0700 ext4 state directory outside the controller restore domain.
func ProvisionExclusion(directory string, e ExclusionEnrollment) error {
	if !e.Valid() {
		return ErrHeld
	}
	dir, err := lockDirectory(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, name := range []string{"enrollment.json", "active_lease.json", "retire_authorized.json", "continuity_broken.json"} {
		if _, err := readRecord(dir, name); !errors.Is(err, errRecordAbsent) {
			return ErrHeld
		}
	}
	return writeRecord(dir, "enrollment.json", canonical(e))
}

// OpenExclusionAuthority opens a provisioned exclusion authority bound to a
// live host platform exclusion fence, an independent generation fence, and
// strictly separated owner/custodian/enforcer keys.
func OpenExclusionAuthority(
	e ExclusionEnrollment,
	directory string,
	ownerKey, custodianKey ed25519.PublicKey,
	signing ed25519.PrivateKey,
	platform platformFence,
	fence GenerationFenceChecker,
) (*ExclusionAuthority, error) {
	if !e.Valid() || platform == nil || fence == nil ||
		!filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" ||
		len(signing) != ed25519.PrivateKeySize ||
		!validHash(hex.EncodeToString(ownerKey)) || !validHash(hex.EncodeToString(custodianKey)) ||
		ownerKey.Equal(custodianKey) || ownerKey.Equal(signing.Public()) || custodianKey.Equal(signing.Public()) {
		return nil, ErrHeld
	}
	a := &ExclusionAuthority{
		enrollment: e,
		directory:  directory,
		ownerKey:   append(ed25519.PublicKey(nil), ownerKey...),
		custodian:  append(ed25519.PublicKey(nil), custodianKey...),
		signing:    append(ed25519.PrivateKey(nil), signing...),
		platform:   platform,
		fence:      fence,
		bootID:     readHostBootID,
		now:        func() time.Time { return time.Now().UTC() },
	}
	f, err := lockDirectory(a.directory)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := readRecord(f, "enrollment.json")
	if err != nil || !bytes.Equal(raw, canonical(e)) {
		return nil, ErrHeld
	}
	return a, nil
}

func (a *ExclusionAuthority) recordBreak(f *os.File, reason, operation string) {
	if f == nil {
		return
	}
	// Write-once: never overwrite an earlier continuity-loss record.
	if _, err := readRecord(f, "continuity_broken.json"); !errors.Is(err, errRecordAbsent) {
		return
	}
	al := a.enrollment.Allocation
	_ = writeRecord(f, "continuity_broken.json", canonical(exclusionBreakJournal{
		Reason:           reason,
		Operation:        operation,
		Host:             al.Host,
		BootID:           al.BootID,
		PolicyGeneration: a.enrollment.PolicyGeneration,
		PolicySHA256:     a.enrollment.PolicySHA256,
		AllocationSHA256: al.Digest(),
		OwnerIncarnation: al.OwnerIncarnation,
		BrokenAt:         a.now(),
	}))
}

func (a *ExclusionAuthority) verifyLiveContinuity(ctx context.Context, f *os.File, operation string) error {
	if _, err := readRecord(f, "continuity_broken.json"); !errors.Is(err, errRecordAbsent) {
		return ErrHeld
	}
	if a.bootID != nil && a.bootID() != a.enrollment.Allocation.BootID {
		a.recordBreak(f, "boot_id_mismatch_continuity_lost", operation)
		return ErrHeld
	}
	if a.fence.VerifyCurrent(ctx, a.enrollment.Allocation) != nil {
		a.recordBreak(f, "stale_owner_generation", operation)
		return ErrHeld
	}
	if a.platform.Verify(ctx) != nil {
		a.recordBreak(f, "policy_continuity_lost", operation)
		return ErrHeld
	}
	return nil
}

// IssueLease verifies unbroken policy, boot, platform, and generation continuity
// and signs a short-lived, challenge-bound DirExclusionEnvelope covering a lease.
func (a *ExclusionAuthority) IssueLease(ctx context.Context, req ExclusionLeaseRequest) (nativeidentity.DirExclusionEnvelope, error) {
	var zero nativeidentity.DirExclusionEnvelope
	if ctx == nil || ctx.Err() != nil || !validHash(req.Challenge) || req.Allocation != a.enrollment.Allocation {
		return zero, ErrHeld
	}
	if req.PreStart != nil && (!req.PreStart.Valid() || req.PreStart.Allocation != a.enrollment.Allocation) {
		return zero, ErrHeld
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := lockDirectory(a.directory)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	if _, err := readRecord(f, "retire_authorized.json"); !errors.Is(err, errRecordAbsent) {
		return zero, ErrHeld
	}
	if err := a.verifyLiveContinuity(ctx, f, "lease"); err != nil {
		return zero, err
	}
	now := a.now()
	al := a.enrollment.Allocation
	if _, err := readRecord(f, "active_lease.json"); errors.Is(err, errRecordAbsent) {
		rec := exclusionLeaseJournal{
			Host:             al.Host,
			BootID:           al.BootID,
			PolicyGeneration: a.enrollment.PolicyGeneration,
			PolicySHA256:     a.enrollment.PolicySHA256,
			AllocationSHA256: al.Digest(),
			OwnerIncarnation: al.OwnerIncarnation,
			PathsSHA256:      a.enrollment.Paths.Digest(),
			LoopIndex:        al.LoopIndex,
			DiskSequence:     al.DiskSequence,
			DMUUID:           al.DeviceMapper.UUID,
			DMDiskSequence:   al.DeviceMapper.DiskSequence,
			FirstLeasedAt:    now,
		}
		if err := writeRecord(f, "active_lease.json", canonical(rec)); err != nil {
			return zero, ErrHeld
		}
	} else if err != nil {
		return zero, ErrHeld
	}
	// Re-verify platform boundary right before signing.
	if err := a.verifyLiveContinuity(ctx, f, "lease"); err != nil {
		return zero, err
	}
	stmt := nativeidentity.DirExclusionStatement{
		Version:          nativeidentity.DirExclusionVersion,
		AllocationSHA256: al.Digest(),
		PolicyGeneration: a.enrollment.PolicyGeneration,
		PolicySHA256:     a.enrollment.PolicySHA256,
		PathsSHA256:      a.enrollment.Paths.Digest(),
		Challenge:        req.Challenge,
		ObservedAt:       now,
		ExpiresAt:        now.Add(5 * time.Second),
	}
	return nativeidentity.DirExclusionEnvelope{
		Statement: stmt,
		Signature: signature(a.signing, nativeidentity.DirExclusionVersion, stmt),
	}, nil
}

// IssueRetirement verifies unbroken continuity, the owner's exact process
// retirement proof, boot, platform, and generation fence, persists the
// one-operation retirement authorization, and signs a fresh challenge-bound
// DirExclusionEnvelope. Retrying after a lost ACK succeeds ONLY for the exact
// same (OriginalSHA256, DeleteClaim, DeleteOperation, ProcessRecord).
func (a *ExclusionAuthority) IssueRetirement(ctx context.Context, req ExclusionRetireRequest) (nativeidentity.DirExclusionEnvelope, error) {
	var zero nativeidentity.DirExclusionEnvelope
	if ctx == nil || ctx.Err() != nil || !validHash(req.Challenge) ||
		!req.Original.Valid() || req.Original.PreStart.Allocation != a.enrollment.Allocation {
		return zero, ErrHeld
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := lockDirectory(a.directory)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	opName := "retire:" + req.Process.DeleteOperation
	if err := a.verifyLiveContinuity(ctx, f, opName); err != nil {
		return zero, err
	}
	now := a.now()
	p := req.Process
	if p.Version != nativeidentity.DirProcessRetirementVersion || p.StorageBackend != nativeidentity.DirStorageBackend ||
		p.OriginalSHA256 != req.Original.Digest() || p.Challenge != req.Challenge ||
		p.DeleteOutcome != "succeeded" || p.ResourceID != req.Original.PreStart.ResourceID ||
		!p.CgroupRemoved || !p.NamespaceEnded ||
		p.CgroupInode != req.Original.CgroupInode || p.PIDNamespaceInode != req.Original.PIDNamespaceInode ||
		!validHash(p.DeleteClaim) || !validHash(p.TerminalRecord) || p.DeleteOperation == "" ||
		p.DeleteOperation == req.Original.PreStart.CreateOperation || p.DeleteOperation == req.Original.StartOperation ||
		now.Before(p.ObservedAt) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.ObservedAt) > 10*time.Second {
		return zero, ErrHeld
	}
	al := a.enrollment.Allocation
	existingRaw, err := readRecord(f, "retire_authorized.json")
	if errors.Is(err, errRecordAbsent) {
		rec := exclusionRetireJournal{
			Host:             al.Host,
			BootID:           al.BootID,
			PolicyGeneration: a.enrollment.PolicyGeneration,
			PolicySHA256:     a.enrollment.PolicySHA256,
			AllocationSHA256: al.Digest(),
			OwnerIncarnation: al.OwnerIncarnation,
			PathsSHA256:      a.enrollment.Paths.Digest(),
			LoopIndex:        al.LoopIndex,
			DiskSequence:     al.DiskSequence,
			DMUUID:           al.DeviceMapper.UUID,
			DMDiskSequence:   al.DeviceMapper.DiskSequence,
			OriginalSHA256:   req.Original.Digest(),
			DeleteClaim:      p.DeleteClaim,
			DeleteOperation:  p.DeleteOperation,
			ProcessRecord:    p.TerminalRecord,
			AuthorizedAt:     now,
		}
		if err := writeRecord(f, "retire_authorized.json", canonical(rec)); err != nil {
			return zero, ErrHeld
		}
	} else if err == nil {
		var existing exclusionRetireJournal
		if json.Unmarshal(existingRaw, &existing) != nil ||
			existing.OriginalSHA256 != req.Original.Digest() ||
			existing.DeleteClaim != p.DeleteClaim ||
			existing.DeleteOperation != p.DeleteOperation ||
			existing.ProcessRecord != p.TerminalRecord ||
			existing.AllocationSHA256 != al.Digest() ||
			existing.BootID != al.BootID ||
			existing.PolicyGeneration != a.enrollment.PolicyGeneration ||
			existing.PolicySHA256 != a.enrollment.PolicySHA256 {
			return zero, ErrHeld
		}
	} else {
		return zero, ErrHeld
	}
	if err := a.verifyLiveContinuity(ctx, f, opName); err != nil {
		return zero, err
	}
	stmt := nativeidentity.DirExclusionStatement{
		Version:          nativeidentity.DirExclusionVersion,
		AllocationSHA256: al.Digest(),
		PolicyGeneration: a.enrollment.PolicyGeneration,
		PolicySHA256:     a.enrollment.PolicySHA256,
		OriginalSHA256:   req.Original.Digest(),
		DeleteClaim:      p.DeleteClaim,
		DeleteOperation:  p.DeleteOperation,
		PathsSHA256:      a.enrollment.Paths.Digest(),
		Challenge:        req.Challenge,
		ObservedAt:       now,
		ExpiresAt:        now.Add(5 * time.Second),
	}
	return nativeidentity.DirExclusionEnvelope{
		Statement: stmt,
		Signature: signature(a.signing, nativeidentity.DirExclusionVersion, stmt),
	}, nil
}

// Status reports the durable state and any hold diagnostics of the exclusion
// authority without mutating state.
func (a *ExclusionAuthority) Status(ctx context.Context) (ExclusionStatus, error) {
	al := a.enrollment.Allocation
	out := ExclusionStatus{
		State:            "active",
		Host:             al.Host,
		BootID:           al.BootID,
		PolicyGeneration: a.enrollment.PolicyGeneration,
		PolicySHA256:     a.enrollment.PolicySHA256,
		AllocationSHA256: al.Digest(),
		OwnerIncarnation: al.OwnerIncarnation,
		LoopIndex:        al.LoopIndex,
		DiskSequence:     al.DiskSequence,
		DMUUID:           al.DeviceMapper.UUID,
		DMDiskSequence:   al.DeviceMapper.DiskSequence,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := lockDirectory(a.directory)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if _, err := readRecord(f, "active_lease.json"); err == nil {
		out.LeaseIssued = true
	}
	if raw, err := readRecord(f, "retire_authorized.json"); err == nil {
		var r exclusionRetireJournal
		if json.Unmarshal(raw, &r) == nil {
			out.AuthorizedDeleteOperation = r.DeleteOperation
			out.State = "retire_authorized"
		}
	}
	if raw, err := readRecord(f, "continuity_broken.json"); err == nil {
		var b exclusionBreakJournal
		if json.Unmarshal(raw, &b) == nil {
			out.State = "held"
			out.HoldReason = b.Reason
			return out, nil
		}
	}
	if a.bootID != nil && a.bootID() != al.BootID {
		out.State = "held"
		out.HoldReason = "boot_id_mismatch_continuity_lost"
		return out, nil
	}
	if ctx != nil && ctx.Err() == nil {
		if a.fence.VerifyCurrent(ctx, al) != nil {
			out.State = "held"
			out.HoldReason = "stale_owner_generation"
			return out, nil
		}
		if a.platform.Verify(ctx) != nil {
			out.State = "held"
			out.HoldReason = "policy_continuity_lost"
			return out, nil
		}
	}
	return out, nil
}

// NewExclusionServer creates a pinned TLS 1.3 mTLS HTTP server exposing
// RouteExclusionLease and RouteExclusionRetire to the owner role, and
// RouteExclusionStatus to the reader role.
func NewExclusionServer(address string, conf *tls.Config, auth *ExclusionAuthority, ownerSPKI, readerSPKI string) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	if !addressOK(address) || pinned == nil || auth == nil ||
		!validHash(ownerSPKI) || !validHash(readerSPKI) ||
		own == ownerSPKI || own == readerSPKI || ownerSPKI == readerSPKI {
		return nil, ErrHeld
	}
	pinned.ClientCAs, pinned.ClientAuth = pinned.RootCAs, tls.RequireAndVerifyClientCert
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if key := verifiedKey(&state); key == ownerSPKI || key == readerSPKI {
			return nil
		}
		return ErrHeld
	}
	s := &http.Server{
		Addr:              address,
		TLSConfig:         pinned,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       4 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    4096,
	}
	s.SetKeepAlivesEnabled(false)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.ContentLength <= 0 || r.ContentLength > bodyLimit || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		key := verifiedKey(r.TLS)
		var response any
		var err error
		switch r.URL.Path {
		case RouteExclusionLease:
			var req ExclusionLeaseRequest
			if key == ownerSPKI && exactJSON(r.Body, &req) {
				response, err = auth.IssueLease(ctx, req)
			}
		case RouteExclusionRetire:
			var req ExclusionRetireRequest
			if key == ownerSPKI && exactJSON(r.Body, &req) {
				response, err = auth.IssueRetirement(ctx, req)
			}
		case RouteExclusionStatus:
			var req struct{}
			if key == readerSPKI && exactJSON(r.Body, &req) {
				response, err = auth.Status(ctx)
			}
		}
		if response == nil || err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(canonical(response))
	})
	return s, nil
}
