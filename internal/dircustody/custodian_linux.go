//go:build linux

// Package dircustody owns only the physical lifetime of one commissioned dir
// allocation. It has no Incus, GARM, or reservation database credential.
package dircustody

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var ErrHeld = errors.New("dir custody unresolved; preserve the original charge and journal")

type Enrollment struct {
	Allocation   nativeidentity.DirAllocation        `json:"allocation"`
	Paths        remotedisktelemetry.GuardedDirPaths `json:"paths"`
	RootRelative string                              `json:"root_relative"`
	PolicySHA256 string                              `json:"exclusion_policy_sha256"`
	InitialHead  writeranchor.Head                   `json:"initial_head"`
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
		return filepath.Join("containers", pre.NativeName, "rootfs")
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
	PreStart  *nativeidentity.DirPreStart `json:"pre_start,omitempty"`
	Challenge string                      `json:"challenge"`
	Exclusion json.RawMessage             `json:"exclusion_receipt"`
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

type retainedAnchor interface {
	Spend(context.Context, writeranchor.RetirementSpend) (writeranchor.Head, error)
	PredictSpend(writeranchor.RetirementSpend) writeranchor.Head
	VerifyRetainedCurrent(context.Context, writeranchor.Head) error
}

type Custodian struct {
	enrollment Enrollment
	directory  string
	anchor     retainedAnchor
	owner      ed25519.PublicKey
	exclusion  ed25519.PublicKey
	signing    ed25519.PrivateKey
	platform   platformFence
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
	if anchor == nil || platform == nil || platform.enrollment != enrollment ||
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

func (c *Custodian) lease(ctx context.Context, req LeaseRequest) (LeaseReply, error) {
	var out LeaseReply
	if c.withdraw == nil {
		return out, ErrHeld
	}
	if c.platform != nil && c.platform.Verify(ctx) != nil {
		return out, ErrHeld
	}
	f, err := c.lock()
	if err != nil {
		return out, err
	}
	defer f.Close()
	if _, err := readRecord(f, "intent.json"); !errors.Is(err, errRecordAbsent) {
		return out, ErrHeld
	}
	e, at := c.enrollment, time.Now().UTC()
	exclusion, err := nativeidentity.VerifyDirExclusion(req.Exclusion, c.exclusion, e.PolicySHA256, req.Challenge, at)
	if err != nil || !exclusion.CoversLease(e.Allocation, e.Paths.Digest(), req.Challenge, at) ||
		c.anchor.VerifyRetainedCurrent(ctx, e.InitialHead) != nil {
		return out, ErrHeld
	}
	sample, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, e.Allocation, e.Paths)
	if err != nil {
		return out, ErrHeld
	}
	preStart := ""
	if req.PreStart != nil {
		root := e.rootFor(*req.PreStart)
		if root == "" || !remotedisktelemetry.VerifyGuardedDirRoot(ctx, e.Paths, root, *req.PreStart) {
			return out, ErrHeld
		}
		preStart = req.PreStart.Digest()
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || !exclusion.CoversLease(e.Allocation, e.Paths.Digest(), req.Challenge, now.Add(2*time.Second)) ||
		(c.platform != nil && c.platform.Verify(ctx) != nil) {
		return out, ErrHeld
	}
	ends := now.Add(2 * time.Second)
	lease := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: e.Allocation.Digest(), PreStartSHA256: preStart, Challenge: req.Challenge,
		ObservedAt: now, ExpiresAt: ends}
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
	if c.platform != nil && c.platform.Verify(ctx) != nil {
		return ErrHeld
	}
	f, err := c.lock()
	if err != nil {
		return err
	}
	defer f.Close()
	e, at := c.enrollment, time.Now().UTC()
	if req.Original.PreStart.Allocation != e.Allocation {
		return ErrHeld
	}
	process, err := nativeidentity.VerifyDirProcessRetirement(req.Process, req.Original, nativeidentity.DirRetirementTrust{
		OwnerKey: c.owner, Challenge: req.Challenge, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
	}, at)
	if err != nil {
		return ErrHeld
	}
	exclusion, err := nativeidentity.VerifyDirExclusion(req.Exclusion, c.exclusion, e.PolicySHA256, req.Challenge, at)
	if err != nil || !exclusion.CoversRetirement(req.Original, e.Paths.Digest(), process, at) {
		return ErrHeld
	}
	record := terminalRecord{Original: req.Original, DeleteClaim: req.DeleteClaim, DeleteID: req.DeleteID,
		ProcessRecord: process.TerminalRecord, PathDigest: e.Paths.Digest()}
	raw := canonical(record)
	if c.anchor.VerifyRetainedCurrent(ctx, e.InitialHead) != nil || (c.platform != nil && c.platform.Verify(ctx) != nil) || writeRecord(f, "intent.json", raw) != nil {
		return ErrHeld
	}
	spend := c.spend("withdraw", commitment("garm-dir-storage-intent/v1", record), e.InitialHead)
	head, err := c.anchor.Spend(ctx, spend)
	now := time.Now()
	if err != nil || head != c.anchor.PredictSpend(spend) || ctx.Err() != nil ||
		!exclusion.CoversRetirement(req.Original, e.Paths.Digest(), process, now) || !now.Before(process.ExpiresAt) ||
		(c.platform != nil && c.platform.Verify(ctx) != nil) ||
		c.withdraw(ctx, req.Original, e.Paths, process, exclusion) != nil || ctx.Err() != nil {
		return ErrHeld
	}
	record.PhysicalHead, record.CompletedAt = head, time.Now().UTC()
	if writeRecord(f, "terminal.json", canonical(record)) != nil {
		return ErrHeld
	}
	return c.publish(ctx, record)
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
		TerminalRecord: key, CheckpointSHA256: head.CheckpointSHA256, CheckpointEpoch: head.Epoch, Challenge: req.Challenge,
		CompletedAt: r.CompletedAt, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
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
