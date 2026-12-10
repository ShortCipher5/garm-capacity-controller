package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDirRetirementRequiresBothCurrentOriginalProofs(t *testing.T) {
	seed := func(b byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	}
	ownerKey, storageKey := seed(1), seed(2)
	h := func(c string) string { return strings.Repeat(c, 64) }
	a := fixtureDirAllocation()
	original := DirIncarnation{
		PreStart: DirPreStart{Allocation: a, ParentClaim: h("1"), CreateClaim: h("2"), CreateOperation: "66666666-6666-4666-8666-666666666666",
			ResourceID: "77777777-7777-4777-8777-777777777777", Root: DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9}},
		StartClaim: h("3"), StartOperation: "88888888-8888-4888-8888-888888888888", RootGeneration: a.FilesystemUUID,
		PIDNamespaceInode: 10, CgroupInode: 20,
	}
	now := time.Now().UTC()
	trust := DirRetirementTrust{OwnerKey: ownerKey.Public().(ed25519.PublicKey), CustodianKey: storageKey.Public().(ed25519.PublicKey),
		Challenge: h("4"), DeleteClaim: h("5"), DeleteID: "99999999-9999-4999-8999-999999999999", CheckpointSHA256: h("6"), CheckpointEpoch: 11}
	owner := DirProcessRetirement{Version: DirProcessRetirementVersion, StorageBackend: DirStorageBackend,
		OriginalSHA256: original.Digest(), DeleteClaim: trust.DeleteClaim, DeleteOperation: trust.DeleteID, DeleteOutcome: "succeeded",
		ResourceID: original.PreStart.ResourceID, CgroupInode: original.CgroupInode, PIDNamespaceInode: original.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: h("7"), Challenge: trust.Challenge,
		CompletedAt: now.Add(-2 * time.Minute), ObservedAt: now, ExpiresAt: now.Add(time.Second)}
	storage := DirStorageRetirement{Version: DirStorageRetirementVersion, StorageBackend: DirStorageBackend,
		OriginalSHA256: original.Digest(), AllocationSHA256: a.Digest(), DeleteClaim: trust.DeleteClaim, DeleteOperation: trust.DeleteID,
		LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence, LoopResult: DirLoopWithdrawn, BackingResult: DirBackingRetired,
		SurvivingReferences: DirSurvivingReferencesNone,
		TerminalRecord:      h("8"), CheckpointSHA256: trust.CheckpointSHA256, CheckpointEpoch: trust.CheckpointEpoch,
		Challenge: trust.Challenge, CompletedAt: now.Add(-time.Minute), ObservedAt: now, ExpiresAt: now.Add(time.Second)}
	marshal := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	proofFor := func(o DirProcessRetirement, s DirStorageRetirement, pins DirRetirementTrust, at time.Time) (DirRetirementEvidence, error) {
		ob := hex.EncodeToString(ed25519.Sign(ownerKey, append([]byte(DirProcessRetirementVersion+"\x00"), marshal(o)...)))
		sb := hex.EncodeToString(ed25519.Sign(storageKey, append([]byte(DirStorageRetirementVersion+"\x00"), marshal(s)...)))
		return VerifyDirRetirement(marshal(DirProcessRetirementEnvelope{o, ob}), marshal(DirStorageRetirementEnvelope{s, sb}), original, pins, at)
	}
	proof, err := proofFor(owner, storage, trust, now)
	if err != nil || !proof.Matches(original, now) || proof.ReleaseKey() == "" {
		t.Fatalf("retained exact proof was not recovered read-only: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*DirProcessRetirement, *DirStorageRetirement, *DirRetirementTrust)
	}{
		{"quota reset before deletion", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.LoopResult = "quota_reset"
		}},
		{"backing file remains open", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.BackingResult = "unlinked"
		}},
		{"surviving handle reference", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.SurvivingReferences = "one_surviving_handle_reference_observed"
		}},
		{"missing surviving-reference evidence", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.SurvivingReferences = ""
		}},
		{"detached mount still holds the block device", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.LoopResult = "loop_clear_acknowledged"
		}},
		{"same name replacement", func(o *DirProcessRetirement, _ *DirStorageRetirement, _ *DirRetirementTrust) {
			o.ResourceID = a.FilesystemUUID
		}},
		{"restored checkpoint", func(_ *DirProcessRetirement, _ *DirStorageRetirement, p *DirRetirementTrust) { p.CheckpointEpoch++ }},
		{"foreign backend", func(_ *DirProcessRetirement, s *DirStorageRetirement, _ *DirRetirementTrust) {
			s.StorageBackend = "zfs"
		}},
		{"foreign keeper", func(_ *DirProcessRetirement, _ *DirStorageRetirement, p *DirRetirementTrust) {
			p.CustodianKey = seed(3).Public().(ed25519.PublicKey)
		}},
		{"unremoved cgroup", func(o *DirProcessRetirement, _ *DirStorageRetirement, _ *DirRetirementTrust) { o.CgroupRemoved = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, s, p := owner, storage, trust
			tc.mutate(&o, &s, &p)
			if _, err := proofFor(o, s, p, now); err == nil {
				t.Fatal("accepted incomplete or mismatched proof")
			}
		})
	}
	if _, err := proofFor(owner, storage, trust, now.Add(time.Second)); err == nil {
		t.Fatal("expired witness accepted")
	}
	owner.Challenge, storage.Challenge, trust.Challenge = h("9"), h("9"), h("9")
	if readback, err := proofFor(owner, storage, trust, now); err != nil || readback.ReleaseKey() != proof.ReleaseKey() {
		t.Fatal("read-only repair changed the original release key", err)
	}
}
