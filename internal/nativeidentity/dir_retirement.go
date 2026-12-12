package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirProcessRetirementVersion = "garm-native-dir-execution-retirement/v1"
const DirStorageRetirementVersion = "garm-native-dir-storage-retirement/v1"
const DirLoopWithdrawn = "original_loop_removed_unbound_zero_openers"
const DirBackingRetired = "original_single_link_removed_and_closed"
const DirSurvivingReferencesNone = "no_surviving_handle_reference_observed"

// The shipped retirement evidence set is the named single-link backing design
// under the commissioned platform boundary, not an anonymous O_TMPFILE inode.
// A durable allocation identity must be re-verifiable by the independent
// custodian after any process restart, which requires a deterministic path;
// an anonymous inode cannot be re-opened once the allocating process exits, so
// its identity and retirement could never be re-proven. Named backing plus the
// continuously verified boundary positively establishes durable identity
// (dev/inode/mount re-verification), exclusive custody (AppArmor traversal and
// O_PATH denial, BPF cgroup device denial, bounded CapBnd without
// CAP_DAC_READ_SEARCH, masked mount namespace), and safe restart recovery
// (records outside the rollback domain, boot-mismatch and ambiguous-intent
// holds, read-only receipt recovery).
const DirBackingCustodyClass = "named-single-link-root-owned-under-commissioned-boundary/v1"

// Each signer re-observes the retained terminal record for this challenge. The
// completion time can be historical (for example after lost acknowledgment),
// but the attestation and independent checkpoint must be current.
type DirProcessRetirement struct {
	Version           string    `json:"version"`
	StorageBackend    string    `json:"storage_backend"`
	OriginalSHA256    string    `json:"original_sha256"`
	DeleteClaim       string    `json:"delete_claim"`
	DeleteOperation   string    `json:"delete_operation"`
	DeleteOutcome     string    `json:"delete_outcome"`
	ResourceID        string    `json:"resource_id"`
	CgroupInode       uint64    `json:"cgroup_inode"`
	PIDNamespaceInode uint64    `json:"pid_namespace_inode"`
	CgroupRemoved     bool      `json:"cgroup_removed"`
	NamespaceEnded    bool      `json:"pid_namespace_ended"`
	TerminalRecord    string    `json:"terminal_record_sha256"`
	Challenge         string    `json:"challenge"`
	CompletedAt       time.Time `json:"completed_at"`
	ObservedAt        time.Time `json:"observed_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

type DirStorageRetirement struct {
	Version            string `json:"version"`
	StorageBackend     string `json:"storage_backend"`
	OriginalSHA256     string `json:"original_sha256"`
	AllocationSHA256   string `json:"allocation_sha256"`
	PolicyGeneration   uint64 `json:"policy_generation,omitempty"`
	ExclusionPolicySHA string `json:"exclusion_policy_sha256,omitempty"`
	DeleteClaim        string `json:"delete_claim"`
	DeleteOperation    string `json:"delete_operation"`
	LoopIndex          uint32 `json:"loop_index"`
	OriginalDiskSeq    uint64 `json:"original_disk_sequence"`
	LoopResult         string `json:"loop_result"`
	BackingResult      string `json:"backing_result"`
	// SurvivingReferences must record DirSurvivingReferencesNone: the retirement
	// syscalls positively corroborated via /proc/<pid>/{fd,maps} immediately
	// before unlink that no other host process held a descriptor or mapping to
	// the original backing inode (failing closed on unreadable/incomplete metadata).
	SurvivingReferences string    `json:"surviving_references"`
	TerminalRecord      string    `json:"terminal_record_sha256"`
	CheckpointSHA256    string    `json:"checkpoint_sha256"`
	CheckpointEpoch     uint64    `json:"checkpoint_epoch"`
	Challenge           string    `json:"challenge"`
	CompletedAt         time.Time `json:"completed_at"`
	ObservedAt          time.Time `json:"observed_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

type DirProcessRetirementEnvelope struct {
	Statement DirProcessRetirement `json:"statement"`
	Signature string               `json:"signature"`
}

type DirStorageRetirementEnvelope struct {
	Statement DirStorageRetirement `json:"statement"`
	Signature string               `json:"signature"`
}

// DirRetirementTrust comes from the current authoritative writer and retained
// checkpoint channel. Checkpoint fields are never taken from the evidence
// being verified. OwnerKey and CustodianKey represent distinct authorities.
type DirRetirementTrust struct {
	OwnerKey, CustodianKey           ed25519.PublicKey
	Challenge, DeleteClaim, DeleteID string
	CheckpointSHA256                 string
	CheckpointEpoch                  uint64
	PolicyGeneration                 uint64
	ExclusionPolicySHA               string
}

type DirRetirementEvidence struct {
	originalSHA string
	releaseKey  string
	observedAt  time.Time
	expiresAt   time.Time
}

func (e DirRetirementEvidence) Matches(original DirIncarnation, now time.Time) bool {
	return dirDigest(e.releaseKey) && original.Valid() && e.originalSHA == original.Digest() && !now.Before(e.observedAt) && now.Before(e.expiresAt)
}

func (e DirRetirementEvidence) ReleaseKey() string { return e.releaseKey }

func validDirRetirementTime(completed, observed, expires, now time.Time) bool {
	return !completed.IsZero() && completed.Location() == time.UTC && observed.Location() == time.UTC && expires.Location() == time.UTC &&
		!observed.Before(completed) && !now.Before(observed) && now.Before(expires) && expires.Sub(observed) <= 10*time.Second
}

// VerifyDirProcessRetirement checks the native owner's half before the storage
// custodian attempts retirement. The canonical writer still joins this with
// the independently retained storage result before releasing any charge.
func VerifyDirProcessRetirement(raw []byte, original DirIncarnation, trust DirRetirementTrust, now time.Time) (DirProcessRetirement, error) {
	var none DirProcessRetirement
	if !original.Valid() || now.IsZero() || !dirDigest(trust.Challenge) || !dirDigest(trust.DeleteClaim) ||
		!dirUUID(trust.DeleteID) || len(raw) == 0 || len(raw) > 4096 {
		return none, ErrDirCustody
	}
	var owner DirProcessRetirementEnvelope
	if json.Unmarshal(raw, &owner) != nil {
		return none, ErrDirCustody
	}
	canonical, err := json.Marshal(owner)
	o := owner.Statement
	if err != nil || !bytes.Equal(raw, canonical) ||
		!validDirSignature(DirProcessRetirementVersion+"\x00", owner.Signature, o, trust.OwnerKey) ||
		o.Version != DirProcessRetirementVersion || o.StorageBackend != DirStorageBackend || o.OriginalSHA256 != original.Digest() ||
		o.Challenge != trust.Challenge || o.DeleteClaim != trust.DeleteClaim || o.DeleteOperation != trust.DeleteID ||
		trust.DeleteID == original.PreStart.CreateOperation || trust.DeleteID == original.StartOperation ||
		o.DeleteOutcome != "succeeded" || o.ResourceID != original.PreStart.ResourceID || !o.CgroupRemoved || !o.NamespaceEnded ||
		o.CgroupInode != original.CgroupInode || o.PIDNamespaceInode != original.PIDNamespaceInode || !dirDigest(o.TerminalRecord) ||
		!validDirRetirementTime(o.CompletedAt, o.ObservedAt, o.ExpiresAt, now) {
		return none, ErrDirCustody
	}
	return o, nil
}

// VerifyDirRetirement joins exact process and storage evidence under the same
// original and current retained checkpoint. The opaque result is only the
// proof input to an atomic release transaction. It does not release a charge.
func VerifyDirRetirement(ownerRaw, storageRaw []byte, original DirIncarnation, trust DirRetirementTrust, now time.Time) (DirRetirementEvidence, error) {
	var none DirRetirementEvidence
	if !original.Valid() || now.IsZero() || bytes.Equal(trust.OwnerKey, trust.CustodianKey) || !dirDigest(trust.Challenge) ||
		!dirDigest(trust.DeleteClaim) || !dirUUID(trust.DeleteID) || !dirDigest(trust.CheckpointSHA256) || trust.CheckpointEpoch == 0 ||
		len(ownerRaw) == 0 || len(ownerRaw) > 4096 || len(storageRaw) == 0 || len(storageRaw) > 4096 {
		return none, ErrDirCustody
	}
	o, err := VerifyDirProcessRetirement(ownerRaw, original, trust, now)
	var storage DirStorageRetirementEnvelope
	if err != nil || json.Unmarshal(storageRaw, &storage) != nil {
		return none, ErrDirCustody
	}
	st, stErr := json.Marshal(storage)
	s, a := storage.Statement, original.PreStart.Allocation
	id := original.Digest()
	if stErr != nil || !bytes.Equal(storageRaw, st) ||
		!validDirSignature(DirStorageRetirementVersion+"\x00", storage.Signature, s, trust.CustodianKey) ||
		s.Version != DirStorageRetirementVersion || s.StorageBackend != DirStorageBackend || s.OriginalSHA256 != id ||
		s.AllocationSHA256 != a.Digest() || s.CheckpointSHA256 != trust.CheckpointSHA256 || s.CheckpointEpoch != trust.CheckpointEpoch ||
		((s.PolicyGeneration > 0 || s.ExclusionPolicySHA != "") && (s.PolicyGeneration == 0 || !dirDigest(s.ExclusionPolicySHA))) ||
		((trust.PolicyGeneration > 0 || trust.ExclusionPolicySHA != "") &&
			(trust.PolicyGeneration == 0 || !dirDigest(trust.ExclusionPolicySHA) || s.PolicyGeneration != trust.PolicyGeneration || s.ExclusionPolicySHA != trust.ExclusionPolicySHA)) ||
		s.Challenge != trust.Challenge || s.DeleteClaim != trust.DeleteClaim || s.DeleteOperation != trust.DeleteID ||
		s.LoopIndex != a.LoopIndex || s.OriginalDiskSeq != a.DiskSequence || s.LoopResult != DirLoopWithdrawn || s.BackingResult != DirBackingRetired ||
		s.SurvivingReferences != DirSurvivingReferencesNone ||
		!dirDigest(s.TerminalRecord) || !validDirRetirementTime(s.CompletedAt, s.ObservedAt, s.ExpiresAt, now) || s.CompletedAt.Before(o.CompletedAt) {
		return none, ErrDirCustody
	}
	observed, expires := o.ObservedAt, o.ExpiresAt
	if s.ObservedAt.After(observed) {
		observed = s.ObservedAt
	}
	if s.ExpiresAt.Before(expires) {
		expires = s.ExpiresAt
	}
	return DirRetirementEvidence{originalSHA: id, releaseKey: dirCommitment("garm-native-dir-release/v1", a.RequestKey), observedAt: observed, expiresAt: expires}, nil
}
