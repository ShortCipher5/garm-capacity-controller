//go:build linux

// Package dircustody owns only the physical lifetime of one commissioned dir
// allocation. It has no Incus, GARM, or reservation database credential.
package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var ErrHeld = errors.New("dir custody unresolved; preserve the original charge and journal")

type Enrollment struct {
	Allocation       nativeidentity.DirAllocation        `json:"allocation"`
	Paths            remotedisktelemetry.GuardedDirPaths `json:"paths"`
	RootRelative     string                              `json:"root_relative"`
	PolicyGeneration uint64                              `json:"policy_generation,omitempty"`
	PolicySHA256     string                              `json:"exclusion_policy_sha256"`
	InitialHead      writeranchor.Head                   `json:"initial_head"`
}

func (e Enrollment) validRootRelative() bool {
	if e.Allocation.Staged() {
		return e.RootRelative == ""
	}
	return filepath.IsLocal(e.RootRelative) && e.RootRelative != "." && filepath.Clean(e.RootRelative) == e.RootRelative
}

func (e Enrollment) rootFor(pre nativeidentity.DirPreStart) string {
	if !pre.Valid() || pre.Allocation != e.Allocation {
		return ""
	}
	if e.Allocation.Staged() {
		return e.Allocation.RunnerRoot(pre.NativeName)
	}
	return e.RootRelative
}

type RetireRequest struct {
	Original    nativeidentity.DirIncarnation `json:"original"`
	Challenge   string                        `json:"challenge"`
	DeleteClaim string                        `json:"delete_claim"`
	DeleteID    string                        `json:"delete_id"`
	Process     json.RawMessage               `json:"process_receipt"`
	Exclusion   json.RawMessage               `json:"exclusion_receipt"`
}

type LeaseRequest struct {
	AttestExclusionPolicy bool                        `json:"attest_exclusion_policy,omitempty"`
	PreStart              *nativeidentity.DirPreStart `json:"pre_start,omitempty"`
	Challenge             string                      `json:"challenge"`
	Exclusion             json.RawMessage             `json:"exclusion_receipt"`
}

type LeaseReply struct {
	Lease    nativeidentity.DirLeaseEnvelope    `json:"lease"`
	Headroom nativeidentity.DirHeadroomEnvelope `json:"headroom"`
}

type RetainedReceiptRequest struct {
	Original    nativeidentity.DirIncarnation `json:"original"`
	Challenge   string                        `json:"challenge"`
	DeleteClaim string                        `json:"delete_claim"`
	DeleteID    string                        `json:"delete_id"`
}

type terminalRecord struct {
	Original      nativeidentity.DirIncarnation `json:"original"`
	DeleteClaim   string                        `json:"delete_claim"`
	DeleteID      string                        `json:"delete_id"`
	ProcessRecord string                        `json:"process_record_sha256"`
	PathDigest    string                        `json:"paths_sha256"`
	PhysicalHead  writeranchor.Head             `json:"physical_head"`
	CompletedAt   time.Time                     `json:"completed_at"`
}

// WithdrawnRecord is the durable post-withdrawal phase marker. It is written
// only after the physical withdrawal chain returns success, so a later
// restart can skip the destructive step with conclusive evidence and rebuild
// the identical terminal record bytes.
type WithdrawnRecord struct {
	Intent       string            `json:"intent_sha256"`
	PhysicalHead writeranchor.Head `json:"physical_head"`
	CompletedAt  time.Time         `json:"completed_at"`
}

// WithdrawHoldRecord durably classifies a failed withdrawal attempt for one
// exact retirement intent. Only storage_busy may resume: every other class
// means partial mutation or uncertain identity, so the charge is preserved
// for explicit reconciliation and the syscall chain is never re-run. A later
// hard class replaces an earlier busy class, so a hard hold stays durable.
type WithdrawHoldRecord struct {
	Intent     string    `json:"intent_sha256"`
	Seq        uint64    `json:"seq"`
	Class      string    `json:"class"`
	RecordedAt time.Time `json:"recorded_at"`
}

// WithdrawAttemptRecord durably marks that the destructive chain entered for
// one exact retirement intent. It is written before any syscall and is never
// overwritten: together with the withdrawn marker and the classified hold it
// bounds every crash window. An attempt whose outcome was never recorded
// holds for reconciliation instead of re-running destructive work on
// uncertain identity.
type WithdrawAttemptRecord struct {
	Intent    string    `json:"intent_sha256"`
	Seq       uint64    `json:"seq"`
	StartedAt time.Time `json:"started_at"`
}

type retainedAnchor interface {
	Spend(context.Context, writeranchor.RetirementSpend) (writeranchor.Head, error)
	PredictSpend(writeranchor.RetirementSpend) writeranchor.Head
	VerifyRetainedCurrent(context.Context, writeranchor.Head) error
}

// HoldRecord durably explains why custody was held without ever altering
// immutable enrollment, intent, or terminal records.
type HoldRecord struct {
	Reason           string    `json:"reason"`
	Operation        string    `json:"operation"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	BootID           string    `json:"boot_id"`
	PolicyGeneration uint64    `json:"policy_generation,omitempty"`
	PolicySHA256     string    `json:"policy_sha256"`
	OwnerIncarnation string    `json:"owner_incarnation"`
	RecordedAt       time.Time `json:"recorded_at"`
}

// StatusReport gives operators and preflight checks an inspectable view of
// one allocation's storage custody state and exact hold reason when held.
type StatusReport struct {
	State              string             `json:"state"`
	HoldReason         string             `json:"hold_reason,omitempty"`
	LastOperation      string             `json:"last_operation,omitempty"`
	Host               string             `json:"host"`
	BootID             string             `json:"boot_id"`
	PolicyGeneration   uint64             `json:"policy_generation,omitempty"`
	PolicySHA256       string             `json:"policy_sha256"`
	AllocationSHA256   string             `json:"allocation_sha256"`
	OwnerIncarnation   string             `json:"owner_incarnation"`
	LoopIndex          uint32             `json:"loop_index"`
	DiskSequence       uint64             `json:"disk_sequence"`
	DMName             string             `json:"dm_name,omitempty"`
	DMUUID             string             `json:"dm_uuid,omitempty"`
	DMDiskSequence     uint64             `json:"dm_disk_sequence,omitempty"`
	CompletedAt        *time.Time         `json:"completed_at,omitempty"`
	TerminalCheckpoint *writeranchor.Head `json:"terminal_checkpoint,omitempty"`
}

func readHostBootID() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func classifyWithdrawError(err error) string {
	switch {
	case remotedisktelemetry.IsBusyError(err):
		return "storage_busy"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirFenceLost):
		return "policy_continuity_lost"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirIdentityMismatch):
		return "storage_identity_mismatch"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirUnreclaimed):
		return "storage_unreclaimed"
	case errors.Is(err, remotedisktelemetry.ErrGuardedDirObservation):
		return "storage_observation_incomplete"
	default:
		return "withdraw_failed"
	}
}

type Custodian struct {
	enrollment Enrollment
	directory  string
	anchor     retainedAnchor
	owner      ed25519.PublicKey
	exclusion  ed25519.PublicKey
	signing    ed25519.PrivateKey
	platform   platformFence
	bootID     func() string
	withdraw   func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error
}

func validHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s && s != stringOfZeroDigest
}

const stringOfZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

func Open(enrollment Enrollment, directory string, anchor *writeranchor.RetirementClient, owner, enforcer ed25519.PublicKey, signing ed25519.PrivateKey) (*Custodian, error) {
	if anchor == nil || !anchor.MatchesOwnerEnrollment(enrollment.Allocation.OwnerIncarnation, enrollment.Allocation.OwnerScopeSHA256) {
		return nil, ErrHeld
	}
	// Retained receipts stay available to the commissioned reader. A pinned
	// signer does not install a platform exclusion boundary or keep it in
	// force through the withdrawal syscall.
	return open(enrollment, directory, anchor, owner, enforcer, signing, nil)
}

// OpenWithPlatform wires an active, kernel-verified host platform exclusion
// boundary into the custodian's lease and retirement paths. Every lease and
// every destructive retirement syscall re-verifies the live platform boundary.
// Read-only receipt/checkpoint recovery remains unaffected if the platform
// boundary later closes after terminal publication.
func OpenWithPlatform(enrollment Enrollment, directory string, anchor *writeranchor.RetirementClient, owner, enforcer ed25519.PublicKey, signing ed25519.PrivateKey, platform *HostPlatform) (*Custodian, error) {
	if anchor == nil || platform == nil || platform.enrollment != enrollment || enrollment.PolicyGeneration == 0 ||
		!anchor.MatchesOwnerEnrollment(enrollment.Allocation.OwnerIncarnation, enrollment.Allocation.OwnerScopeSHA256) {
		return nil, ErrHeld
	}
	withdraw := func(ctx context.Context, original nativeidentity.DirIncarnation, paths remotedisktelemetry.GuardedDirPaths,
		process nativeidentity.DirProcessRetirement, exclusion nativeidentity.DirExclusion) error {
		return remotedisktelemetry.WithdrawGuardedDirAllocationWithFence(ctx, original, paths, process, exclusion, platform.Verify)
	}
	c, err := open(enrollment, directory, anchor, owner, enforcer, signing, withdraw)
	if err != nil {
		return nil, err
	}
	c.platform = platform
	c.bootID = readHostBootID
	return c, nil
}

func open(e Enrollment, directory string, anchor retainedAnchor, owner, enforcer ed25519.PublicKey, signing ed25519.PrivateKey,
	withdraw func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error) (*Custodian, error) {
	if !e.Allocation.Valid() || !validHash(e.PolicySHA256) || !validHash(e.InitialHead.CheckpointSHA256) || e.InitialHead.Epoch == 0 ||
		!filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" || anchor == nil ||
		!e.validRootRelative() ||
		len(signing) != ed25519.PrivateKeySize || !validHash(hex.EncodeToString(owner)) || !validHash(hex.EncodeToString(enforcer)) ||
		owner.Equal(enforcer) || owner.Equal(signing.Public()) || enforcer.Equal(signing.Public()) {
		return nil, ErrHeld
	}
	c := &Custodian{
		enrollment: e,
		directory:  directory,
		anchor:     anchor,
		owner:      append(ed25519.PublicKey(nil), owner...),
		exclusion:  append(ed25519.PublicKey(nil), enforcer...),
		signing:    append(ed25519.PrivateKey(nil), signing...),
		withdraw:   withdraw,
	}
	f, err := c.lock()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The operator provisions this immutable record explicitly. Never adopt
	// an empty, restored, or substituted custody journal on first request.
	raw, err := readRecord(f, "enrollment.json")
	if err != nil || string(raw) != string(canonical(e)) {
		return nil, ErrHeld
	}
	return c, nil
}

func canonical(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return raw
}

func commitment(domain string, v any) string {
	raw := canonical(v)
	sum := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

func signature(key ed25519.PrivateKey, domain string, v any) string {
	return hex.EncodeToString(ed25519.Sign(key, append([]byte(domain+"\x00"), canonical(v)...)))
}

func (c *Custodian) bootMatches() bool {
	if c.bootID == nil {
		return true
	}
	return c.bootID() == c.enrollment.Allocation.BootID
}

func (c *Custodian) recordHold(f *os.File, reason, operation string) {
	if f == nil {
		return
	}
	a := c.enrollment.Allocation
	_ = replaceRecord(f, "hold.json", canonical(HoldRecord{
		Reason:           reason,
		Operation:        operation,
		AllocationSHA256: a.Digest(),
		BootID:           a.BootID,
		PolicyGeneration: c.enrollment.PolicyGeneration,
		PolicySHA256:     c.enrollment.PolicySHA256,
		OwnerIncarnation: a.OwnerIncarnation,
		RecordedAt:       time.Now().UTC(),
	}))
}

func (c *Custodian) lease(ctx context.Context, req LeaseRequest) (LeaseReply, error) {
	var out LeaseReply
	if c.withdraw == nil {
		return out, ErrHeld
	}
	f, err := c.lock()
	if err != nil {
		return out, err
	}
	defer f.Close()
	if !c.bootMatches() {
		c.recordHold(f, "boot_id_mismatch_requires_reconciliation", "lease")
		return out, ErrHeld
	}
	if c.platform != nil && c.platform.Verify(ctx) != nil {
		c.recordHold(f, "policy_continuity_lost", "lease")
		return out, ErrHeld
	}
	if _, err := readRecord(f, "intent.json"); !errors.Is(err, errRecordAbsent) {
		return out, ErrHeld
	}
	e, at := c.enrollment, time.Now().UTC()
	exclusion, err := nativeidentity.VerifyDirExclusionWithGeneration(req.Exclusion, c.exclusion, e.PolicySHA256, e.PolicyGeneration, req.Challenge, at)
	if err != nil || !exclusion.CoversLease(e.Allocation, e.Paths.Digest(), req.Challenge, at) {
		c.recordHold(f, "missing_or_mismatched_proof", "lease")
		return out, ErrHeld
	}
	if c.anchor.VerifyRetainedCurrent(ctx, e.InitialHead) != nil {
		c.recordHold(f, "stale_anchor_checkpoint", "lease")
		return out, ErrHeld
	}
	sample, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, e.Allocation, e.Paths)
	if err != nil {
		c.recordHold(f, classifyWithdrawError(err), "lease")
		return out, ErrHeld
	}
	preStart := ""
	if req.PreStart != nil {
		root := e.rootFor(*req.PreStart)
		if root == "" || !remotedisktelemetry.VerifyGuardedDirRoot(ctx, e.Paths, root, *req.PreStart) {
			c.recordHold(f, "storage_identity_mismatch", "lease")
			return out, ErrHeld
		}
		preStart = req.PreStart.Digest()
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || !exclusion.CoversLease(e.Allocation, e.Paths.Digest(), req.Challenge, now.Add(2*time.Second)) ||
		!c.bootMatches() || (c.platform != nil && c.platform.Verify(ctx) != nil) {
		c.recordHold(f, "policy_continuity_lost", "lease")
		return out, ErrHeld
	}
	ends := now.Add(2 * time.Second)
	lease := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: e.Allocation.Digest(), PreStartSHA256: preStart, Challenge: req.Challenge,
		ObservedAt: now, ExpiresAt: ends}
	if req.AttestExclusionPolicy {
		if e.PolicyGeneration == 0 || !validHash(e.PolicySHA256) {
			return out, ErrHeld
		}
		lease.PolicyGeneration = e.PolicyGeneration
		lease.PolicySHA256 = e.PolicySHA256
	}
	headroom := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: e.Allocation.Digest(), BackingDirectory: e.Allocation.BackingDirectory, AvailableBytes: sample.AvailableBytes,
		Challenge: req.Challenge, ObservedAt: sample.ObservedAt, ExpiresAt: ends}
	return LeaseReply{
		Lease:    nativeidentity.DirLeaseEnvelope{Statement: lease, Signature: signature(c.signing, nativeidentity.DirLeaseVersion, lease)},
		Headroom: nativeidentity.DirHeadroomEnvelope{Statement: headroom, Signature: signature(c.signing, nativeidentity.DirHeadroomVersion, headroom)},
	}, nil
}

func (c *Custodian) spend(phase, record string, head writeranchor.Head) writeranchor.RetirementSpend {
	a := c.enrollment.Allocation
	return writeranchor.RetirementSpend{ExpectedHead: head, Generation: a.OwnerIncarnation,
		Allocation: commitment("garm-dir-storage-attempt/v1", [2]string{a.RequestKey, phase}), Incarnation: record}
}

func (c *Custodian) retire(ctx context.Context, req RetireRequest) error {
	if c.withdraw == nil {
		return ErrHeld
	}
	f, err := c.lock()
	if err != nil {
		return err
	}
	defer f.Close()
	opName := "retire:" + req.DeleteID
	if !c.bootMatches() {
		c.recordHold(f, "boot_id_mismatch_requires_reconciliation", opName)
		return ErrHeld
	}
	if c.platform != nil && c.platform.Verify(ctx) != nil {
		c.recordHold(f, "policy_continuity_lost", opName)
		return ErrHeld
	}
	e, at := c.enrollment, time.Now().UTC()
	if req.Original.PreStart.Allocation != e.Allocation {
		c.recordHold(f, "storage_identity_mismatch", opName)
		return ErrHeld
	}
	process, err := nativeidentity.VerifyDirProcessRetirement(req.Process, req.Original, nativeidentity.DirRetirementTrust{
		OwnerKey: c.owner, Challenge: req.Challenge, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
	}, at)
	if err != nil {
		c.recordHold(f, "missing_or_mismatched_proof", opName)
		return ErrHeld
	}
	exclusion, err := nativeidentity.VerifyDirExclusionWithGeneration(req.Exclusion, c.exclusion, e.PolicySHA256, e.PolicyGeneration, req.Challenge, at)
	if err != nil || !exclusion.CoversRetirement(req.Original, e.Paths.Digest(), process, at) {
		c.recordHold(f, "missing_or_mismatched_proof", opName)
		return ErrHeld
	}
	record := terminalRecord{Original: req.Original, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
		ProcessRecord: process.TerminalRecord, PathDigest: e.Paths.Digest()}
	raw := canonical(record)
	recordDigest := commitment("garm-dir-storage-intent/v1", record)
	spend := c.spend("withdraw", recordDigest, e.InitialHead)
	expectedHead := c.anchor.PredictSpend(spend)

	// Phase 1: durable one-use intent. The immutable record binds the exact
	// original, delete claim/id and path identity. An identical intent means
	// this same operation is resuming; a different one is never overwritten.
	intentRaw, intentErr := readRecord(f, "intent.json")
	switch {
	case errors.Is(intentErr, errRecordAbsent):
		if writeRecord(f, "intent.json", raw) != nil {
			c.recordHold(f, "retirement_already_attempted", opName)
			return ErrHeld
		}
	case intentErr != nil:
		return ErrHeld
	case !bytes.Equal(intentRaw, raw):
		c.recordHold(f, "retirement_identity_mismatch", opName)
		return ErrHeld
	}

	// Phase 2: one-use anchor checkpoint. Exactly one spend ever commits for
	// this intent: resume by comparing the anchor's current head against the
	// deterministic predictions (the spend commitment binds this operation),
	// and hold with a clear reconciliation path on continuity loss.
	switch {
	case c.anchor.VerifyRetainedCurrent(ctx, expectedHead) == nil:
	case c.anchor.VerifyRetainedCurrent(ctx, e.InitialHead) == nil:
		head, err := c.anchor.Spend(ctx, spend)
		if err != nil || head != expectedHead || ctx.Err() != nil {
			c.recordHold(f, "anchor_spend_failed", opName)
			return ErrHeld
		}
	default:
		c.recordHold(f, "anchor_checkpoint_continuity_lost", opName)
		return ErrHeld
	}
	now := time.Now()
	if !exclusion.CoversRetirement(req.Original, e.Paths.Digest(), process, now) || !now.Before(process.ExpiresAt) ||
		!c.bootMatches() || (c.platform != nil && c.platform.Verify(ctx) != nil) {
		c.recordHold(f, "policy_continuity_lost", opName)
		return ErrHeld
	}

	// Phase 3: physical withdrawal. withdrawn.json is written only after the
	// chain returns success; withdraw-attempt.json marks chain entry before
	// any syscall; withdraw-hold.json classifies a failed attempt and may be
	// replaced by a later, harder class (busy -> hard stays durable). Resume
	// is permitted only on positive, original-bound phase evidence: an
	// unrecorded outcome holds for reconciliation and never re-runs the
	// destructive syscalls on uncertain identity.
	var withdrawn WithdrawnRecord
	withdrawnRaw, withdrawnErr := readRecord(f, "withdrawn.json")
	resumeWithdraw := false
	switch {
	case withdrawnErr == nil:
		if json.Unmarshal(withdrawnRaw, &withdrawn) != nil || withdrawn.Intent != recordDigest {
			c.recordHold(f, "retirement_identity_mismatch", opName)
			return ErrHeld
		}
	case !errors.Is(withdrawnErr, errRecordAbsent):
		return ErrHeld
	default:
		resumeWithdraw = true
	}
	if resumeWithdraw {
		attemptRaw, attemptErr := readRecord(f, "withdraw-attempt.json")
		holdRaw, holdErr := readRecord(f, "withdraw-hold.json")
		var attempt WithdrawAttemptRecord
		var hold WithdrawHoldRecord
		attemptOK := attemptErr == nil && json.Unmarshal(attemptRaw, &attempt) == nil && attempt.Intent == recordDigest
		holdOK := holdErr == nil && json.Unmarshal(holdRaw, &hold) == nil && hold.Intent == recordDigest
		if attemptErr != nil && !errors.Is(attemptErr, errRecordAbsent) {
			return ErrHeld
		}
		if holdErr != nil && !errors.Is(holdErr, errRecordAbsent) {
			return ErrHeld
		}
		// The authority to retry belongs to the LATEST completed attempt: a
		// prior storage_busy outcome authorizes exactly one further attempt,
		// which is marked in-progress before any syscall. An attempt that
		// entered withdrawal without a durable outcome holds regardless of any
		// earlier busy record, so a failed outcome write can never resurrect
		// stale busy authority.
		seq := uint64(1)
		switch {
		case attemptOK && holdOK && hold.Seq == attempt.Seq && hold.Class == "storage_busy":
			seq = attempt.Seq + 1
			if err := replaceRecord(f, "withdraw-attempt.json", canonical(WithdrawAttemptRecord{Intent: recordDigest, Seq: seq, StartedAt: time.Now().UTC()})); err != nil {
				c.recordHold(f, "withdraw_attempt_record_failed", opName)
				return ErrHeld
			}
		case !attemptOK && !holdOK:
			if err := writeRecord(f, "withdraw-attempt.json", canonical(WithdrawAttemptRecord{Intent: recordDigest, Seq: 1, StartedAt: time.Now().UTC()})); err != nil {
				c.recordHold(f, "withdraw_attempt_record_failed", opName)
				return ErrHeld
			}
		case attemptOK && !holdOK:
			// The chain entered but its outcome was never recorded; an
			// earlier busy record (if any) is stale for this attempt.
			c.recordHold(f, "withdraw_outcome_unrecorded_requires_reconciliation", opName)
			return ErrHeld
		case attemptOK && holdOK && hold.Seq == attempt.Seq && hold.Class == "attempt_in_progress":
			c.recordHold(f, "withdraw_outcome_unrecorded_requires_reconciliation", opName)
			return ErrHeld
		case attemptOK && holdOK && hold.Seq == attempt.Seq:
			// A completed hard (non-busy) outcome for the latest attempt.
			c.recordHold(f, "withdraw_failure_requires_reconciliation", opName)
			return ErrHeld
		default:
			c.recordHold(f, "retirement_identity_mismatch", opName)
			return ErrHeld
		}
		if err := replaceRecord(f, "withdraw-hold.json", canonical(WithdrawHoldRecord{Intent: recordDigest, Seq: seq, Class: "attempt_in_progress", RecordedAt: time.Now().UTC()})); err != nil {
			c.recordHold(f, "withdraw_hold_record_failed", opName)
			return ErrHeld
		}
		if wErr := c.withdraw(ctx, req.Original, e.Paths, process, exclusion); wErr != nil || ctx.Err() != nil {
			class := classifyWithdrawError(wErr)
			if err := replaceRecord(f, "withdraw-hold.json", canonical(WithdrawHoldRecord{Intent: recordDigest, Seq: seq, Class: class, RecordedAt: time.Now().UTC()})); err != nil {
				// The outcome class is unknown and the stale in-progress
				// record no longer carries busy authority: surface the
				// failure, never ignore it, and hold the charge.
				c.recordHold(f, "withdraw_hold_record_failed", opName)
				return ErrHeld
			}
			c.recordHold(f, class, opName)
			return ErrHeld
		}
		head := c.anchor.PredictSpend(spend)
		withdrawn = WithdrawnRecord{Intent: recordDigest, PhysicalHead: head, CompletedAt: time.Now().UTC()}
		if writeRecord(f, "withdrawn.json", canonical(withdrawn)) != nil {
			c.recordHold(f, "withdrawn_record_write_failed", opName)
			return ErrHeld
		}
	}

	// Phase 4: terminal record + publication, both resumable across restarts.
	record.PhysicalHead, record.CompletedAt = withdrawn.PhysicalHead, withdrawn.CompletedAt
	terminalRaw := canonical(record)
	existing, termErr := readRecord(f, "terminal.json")
	switch {
	case termErr == nil && bytes.Equal(existing, terminalRaw):
	case termErr == nil:
		c.recordHold(f, "terminal_record_conflict", opName)
		return ErrHeld
	case !errors.Is(termErr, errRecordAbsent):
		return ErrHeld
	default:
		if writeRecord(f, "terminal.json", terminalRaw) != nil {
			c.recordHold(f, "terminal_record_write_failed", opName)
			return ErrHeld
		}
	}
	if err := c.publish(ctx, record); err != nil {
		c.recordHold(f, "terminal_publish_pending_recovery", opName)
		return err
	}
	return nil
}

func (c *Custodian) publish(ctx context.Context, r terminalRecord) error {
	spend := c.spend("terminal", commitment("garm-dir-storage-terminal/v1", r), r.PhysicalHead)
	if head, err := c.anchor.Spend(ctx, spend); err != nil || head != c.anchor.PredictSpend(spend) {
		return ErrHeld
	}
	return nil
}

// receipt never replays a physical operation. A durable success plus an
// independently confirmed positive terminal checkpoint can be re-attested
// after restart or a lost acknowledgment.
func (c *Custodian) receipt(ctx context.Context, req RetainedReceiptRequest) (nativeidentity.DirStorageRetirementEnvelope, error) {
	var out nativeidentity.DirStorageRetirementEnvelope
	f, err := c.lock()
	if err != nil {
		return out, err
	}
	defer f.Close()
	r, err := c.readTerminal(f, req)
	if err != nil {
		return out, err
	}
	key := commitment("garm-dir-storage-terminal/v1", r)
	head := c.anchor.PredictSpend(c.spend("terminal", key, r.PhysicalHead))
	if c.anchor.VerifyRetainedCurrent(ctx, head) != nil || ctx.Err() != nil {
		return out, ErrHeld
	}
	a, now := c.enrollment.Allocation, time.Now().UTC()
	if now.Before(r.CompletedAt) {
		return out, ErrHeld
	}
	statement := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: r.Original.Digest(), AllocationSHA256: a.Digest(), DeleteClaim: r.DeleteClaim, DeleteOperation: r.DeleteID,
		LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired,
		SurvivingReferences: nativeidentity.DirSurvivingReferencesNone,
		TerminalRecord:      key, CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: req.Challenge,
		CompletedAt: r.CompletedAt, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
	if c.enrollment.PolicyGeneration > 0 {
		statement.PolicyGeneration = c.enrollment.PolicyGeneration
		statement.ExclusionPolicySHA = c.enrollment.PolicySHA256
	}
	return nativeidentity.DirStorageRetirementEnvelope{Statement: statement, Signature: signature(c.signing, nativeidentity.DirStorageRetirementVersion, statement)}, nil
}

// recover may finish publishing bookkeeping from an existing successful
// terminal record. It cannot create that record or invoke physical teardown.
func (c *Custodian) recover(ctx context.Context, req RetainedReceiptRequest) error {
	f, err := c.lock()
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := c.readTerminal(f, req)
	if err != nil {
		return err
	}
	head := c.anchor.PredictSpend(c.spend("terminal", commitment("garm-dir-storage-terminal/v1", r), r.PhysicalHead))
	if c.anchor.VerifyRetainedCurrent(ctx, head) == nil {
		return nil
	}
	if c.anchor.VerifyRetainedCurrent(ctx, r.PhysicalHead) != nil {
		return ErrHeld
	}
	return c.publish(ctx, r)
}

func (c *Custodian) checkpoint(ctx context.Context, req RetainedReceiptRequest) (writeranchor.Head, error) {
	f, err := c.lock()
	if err != nil {
		return writeranchor.Head{}, err
	}
	defer f.Close()
	r, err := c.readTerminal(f, req)
	if err != nil {
		return writeranchor.Head{}, err
	}
	h := c.anchor.PredictSpend(c.spend("terminal", commitment("garm-dir-storage-terminal/v1", r), r.PhysicalHead))
	if c.anchor.VerifyRetainedCurrent(ctx, h) != nil || ctx.Err() != nil {
		return writeranchor.Head{}, ErrHeld
	}
	return h, nil
}

// Status reports the exact durable lifecycle state and hold reason (if any)
// for the enrolled allocation without mutating state or performing teardown.
func (c *Custodian) Status(ctx context.Context) (StatusReport, error) {
	a := c.enrollment.Allocation
	out := StatusReport{
		State:            "active",
		Host:             a.Host,
		BootID:           a.BootID,
		PolicyGeneration: c.enrollment.PolicyGeneration,
		PolicySHA256:     c.enrollment.PolicySHA256,
		AllocationSHA256: a.Digest(),
		OwnerIncarnation: a.OwnerIncarnation,
		LoopIndex:        a.LoopIndex,
		DiskSequence:     a.DiskSequence,
	}
	if a.DeviceMapper.Present() {
		out.DMName = a.DeviceMapper.Name
		out.DMUUID = a.DeviceMapper.UUID
		out.DMDiskSequence = a.DeviceMapper.DiskSequence
	}
	f, err := c.lock()
	if err != nil {
		return out, err
	}
	defer f.Close()
	if rawHold, holdErr := readRecord(f, "hold.json"); holdErr == nil {
		var h HoldRecord
		if json.Unmarshal(rawHold, &h) == nil {
			out.HoldReason = h.Reason
			out.LastOperation = h.Operation
		}
	}
	if rawTerm, termErr := readRecord(f, "terminal.json"); termErr == nil {
		var r terminalRecord
		if json.Unmarshal(rawTerm, &r) == nil {
			completed := r.CompletedAt
			out.CompletedAt = &completed
			out.LastOperation = "retire:" + r.DeleteID
			h := c.anchor.PredictSpend(c.spend("terminal", commitment("garm-dir-storage-terminal/v1", r), r.PhysicalHead))
			if c.anchor.VerifyRetainedCurrent(ctx, h) == nil {
				out.State = "retired_published"
				out.HoldReason = ""
				out.TerminalCheckpoint = &h
				return out, nil
			}
			if c.anchor.VerifyRetainedCurrent(ctx, r.PhysicalHead) == nil {
				out.State = "retired_publish_pending"
				if out.HoldReason == "" {
					out.HoldReason = "terminal_publish_pending_recovery"
				}
				return out, nil
			}
			out.State = "held"
			if out.HoldReason == "" {
				out.HoldReason = "terminal_checkpoint_unverified"
			}
			return out, nil
		}
	}
	if _, intentErr := readRecord(f, "intent.json"); !errors.Is(intentErr, errRecordAbsent) {
		// The operation is resumable: report exactly which phase it stopped at
		// and why, so an operator (or the next request) can resume or
		// reconcile without guessing. Ambiguity still holds the charge.
		if rawIntent, err := readRecord(f, "intent.json"); err == nil {
			var intent terminalRecord
			if json.Unmarshal(rawIntent, &intent) == nil && intent.Original.Valid() &&
				intent.Original.PreStart.Allocation == a && intent.PathDigest == c.enrollment.Paths.Digest() {
				recordDigest := commitment("garm-dir-storage-intent/v1", terminalRecord{Original: intent.Original,
					DeleteClaim: intent.DeleteClaim, DeleteID: intent.DeleteID, ProcessRecord: intent.ProcessRecord, PathDigest: intent.PathDigest})
				_, withdrawnPresent := readRecord(f, "withdrawn.json")
				if withdrawnPresent == nil {
					out.State = "retiring_terminal_pending"
				} else {
					spend := c.spend("withdraw", recordDigest, c.enrollment.InitialHead)
					expected := c.anchor.PredictSpend(spend)
					switch {
					case c.anchor.VerifyRetainedCurrent(ctx, expected) == nil:
						out.State = "retiring_withdraw_pending"
					case c.anchor.VerifyRetainedCurrent(ctx, c.enrollment.InitialHead) == nil:
						out.State = "retiring_checkpoint_pending"
					default:
						out.State = "held"
						if out.HoldReason == "" {
							out.HoldReason = "anchor_checkpoint_continuity_lost"
						}
						return out, nil
					}
				}
				// A classified withdraw failure decides resumability: only
				// storage_busy may re-enter the syscall chain; every other
				// class holds the charge for explicit reconciliation. An
				// entered chain with no recorded outcome holds as well.
				matched := false
				if rawHold, err := readRecord(f, "withdraw-hold.json"); err == nil {
					var wh WithdrawHoldRecord
					if json.Unmarshal(rawHold, &wh) == nil && wh.Intent == recordDigest {
						matched = true
						switch wh.Class {
						case "storage_busy":
							out.HoldReason = wh.Class
						case "attempt_in_progress":
							out.State = "held"
							out.HoldReason = "withdraw_outcome_unrecorded_requires_reconciliation"
						default:
							out.State = "held"
							out.HoldReason = "withdraw_failure_requires_reconciliation"
						}
					}
				} else if errors.Is(err, errRecordAbsent) {
					if _, attemptErr := readRecord(f, "withdraw-attempt.json"); attemptErr == nil {
						matched = true
						out.State = "held"
						out.HoldReason = "withdraw_outcome_unrecorded_requires_reconciliation"
					}
				}
				if !matched && out.State != "held" {
					// Stale diagnostic holds from other operations must not
					// obscure a resumable retirement phase.
					out.HoldReason = ""
				}
				return out, nil
			}
		}
		out.State = "held"
		if out.HoldReason == "" {
			out.HoldReason = "restart_during_retirement_requires_reconciliation"
		}
		return out, nil
	}
	if !c.bootMatches() {
		out.State = "held"
		out.HoldReason = "boot_id_mismatch_requires_reconciliation"
		return out, nil
	}
	if out.HoldReason != "" {
		out.State = "held"
		return out, nil
	}
	if c.withdraw == nil {
		out.State = "read_only_recovery"
	}
	return out, nil
}
