package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type testAnchor struct {
	head  writeranchor.Head
	lost  uint64
	calls int
}

func (a *testAnchor) PredictSpend(in writeranchor.RetirementSpend) writeranchor.Head {
	return writeranchor.Head{Epoch: in.ExpectedHead.Epoch + 1, CheckpointSHA256: commitment("test-dir-anchor", in)}
}

func (a *testAnchor) Spend(_ context.Context, in writeranchor.RetirementSpend) (writeranchor.Head, error) {
	if in.ExpectedHead != a.head {
		return writeranchor.Head{}, ErrHeld
	}
	a.calls++
	a.head = a.PredictSpend(in)
	if a.head.Epoch == a.lost {
		return writeranchor.Head{}, ErrHeld
	}
	return a.head, nil
}

func (a *testAnchor) VerifyRetainedCurrent(_ context.Context, h writeranchor.Head) error {
	if h != a.head {
		return ErrHeld
	}
	return nil
}

func testEnrollment() (Enrollment, nativeidentity.DirIncarnation) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: h("a"), RequestKey: h("b"),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: "22222222-2222-4222-8222-222222222222",
		GARMPoolID: "33333333-3333-4333-8333-333333333333", Controller: "controller", Host: "host", NativeProject: "private", NativePool: "isolated",
		NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"), DomainID: h("f"), PolicyDigest: h("6"),
		OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"), BootID: "44444444-4444-4444-8444-444444444444",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
	e := Enrollment{Allocation: a, PolicySHA256: h("9"), InitialHead: writeranchor.Head{Epoch: 1, CheckpointSHA256: h("a")},
		RootRelative: "containers/original/rootfs", Paths: remotedisktelemetry.GuardedDirPaths{BackingDirectory: "/fixture/backing",
			BackingFile: "/fixture/backing/image", SourceDirectory: "/fixture/source"}}
	i := nativeidentity.DirIncarnation{
		PreStart: nativeidentity.DirPreStart{Allocation: a, ParentClaim: h("1"), CreateClaim: h("2"),
			CreateOperation: "66666666-6666-4666-8666-666666666666", ResourceID: "77777777-7777-4777-8777-777777777777",
			Root: nativeidentity.DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9}},
		StartClaim: h("3"), StartOperation: "88888888-8888-4888-8888-888888888888", RootGeneration: a.FilesystemUUID,
		PIDNamespaceInode: 10, CgroupInode: 20,
	}
	return e, i
}

func testRequest(e Enrollment, i nativeidentity.DirIncarnation, owner, enforcer ed25519.PrivateKey) RetireRequest {
	h := func(c string) string { return strings.Repeat(c, 64) }
	now := time.Now().UTC()
	p := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: nativeidentity.DirStorageBackend,
		OriginalSHA256: i.Digest(), DeleteClaim: h("5"), DeleteOperation: "99999999-9999-4999-8999-999999999999", DeleteOutcome: "succeeded",
		ResourceID: i.PreStart.ResourceID, CgroupInode: i.CgroupInode, PIDNamespaceInode: i.PIDNamespaceInode, CgroupRemoved: true, NamespaceEnded: true,
		TerminalRecord: h("7"), Challenge: h("8"), CompletedAt: now, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second)}
	x := nativeidentity.DirExclusionStatement{Version: nativeidentity.DirExclusionVersion, AllocationSHA256: e.Allocation.Digest(), PolicySHA256: e.PolicySHA256,
		OriginalSHA256: i.Digest(), DeleteClaim: p.DeleteClaim, DeleteOperation: p.DeleteOperation, PathsSHA256: e.Paths.Digest(),
		Challenge: p.Challenge, ObservedAt: now, ExpiresAt: now.Add(10 * time.Second)}
	return RetireRequest{i, p.Challenge, p.DeleteClaim, p.DeleteOperation,
		canonical(nativeidentity.DirProcessRetirementEnvelope{Statement: p, Signature: signature(owner, p.Version, p)}),
		canonical(nativeidentity.DirExclusionEnvelope{Statement: x, Signature: signature(enforcer, x.Version, x)})}
}

func TestDirCustodianHoldsUnknownAndRecoversOnlyPositiveTerminal(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	enforcer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	for _, tc := range []struct {
		name            string
		lost            uint64
		physicalFailure bool
		wantPhysical    int
		wantProof       bool
		// resumeOK reports whether re-driving the same retired operation after
		// the first failure may complete: the anchor checkpoint evidence is
		// conclusive (committed head equals the deterministic prediction).
		resumeOK bool
	}{
		{"lost_spend_ack", 2, false, 0, true, true},
		{"uncertain_teardown", 0, true, 1, false, false},
		{"lost_terminal_ack", 3, false, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, original := testEnrollment()
			dir, err := os.MkdirTemp(".", ".dir-custody-test-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			dir, err = filepath.Abs(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := Provision(dir, e); err != nil {
				t.Fatal(err)
			}
			pins := &testAnchor{head: e.InitialHead, lost: tc.lost}
			readOnly, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, nil)
			if err != nil {
				t.Fatal(err)
			}
			req := testRequest(e, original, owner, enforcer)
			var exclusion nativeidentity.DirExclusionEnvelope
			if json.Unmarshal(req.Exclusion, &exclusion) != nil {
				t.Fatal("malformed exclusion fixture")
			}
			exclusion.Statement.OriginalSHA256, exclusion.Statement.DeleteClaim, exclusion.Statement.DeleteOperation = "", "", ""
			exclusion.Signature = signature(enforcer, exclusion.Statement.Version, exclusion.Statement)
			if _, err := readOnly.lease(t.Context(), LeaseRequest{Challenge: req.Challenge, Exclusion: canonical(exclusion)}); err == nil {
				t.Fatal("signed input alone opened custody")
			}
			if err := readOnly.retire(t.Context(), req); err == nil || pins.calls != 0 {
				t.Fatal("signed input alone spent a retirement attempt")
			}
			physical := 0
			withdraw := func(context.Context, nativeidentity.DirIncarnation, remotedisktelemetry.GuardedDirPaths, nativeidentity.DirProcessRetirement, nativeidentity.DirExclusion) error {
				physical++
				if tc.physicalFailure {
					return ErrHeld
				}
				return nil
			}
			reopen := func() *Custodian {
				t.Helper()
				c, err := open(e, dir, pins, owner.Public().(ed25519.PublicKey), enforcer.Public().(ed25519.PublicKey), keeper, withdraw)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			c := reopen()
			req = testRequest(e, original, owner, enforcer)
			if err := c.retire(t.Context(), req); err == nil || physical != tc.wantPhysical {
				t.Fatalf("unexpected physical outcome: %d, %v", physical, err)
			}
			c = reopen()
			if tc.resumeOK {
				// The checkpoint evidence is conclusive (the anchor head equals
				// the deterministic spend prediction), so re-driving the same
				// operation completes it exactly once without a second spend.
				if err := c.retire(t.Context(), req); err != nil || physical != tc.wantPhysical+1 {
					t.Fatalf("resumable retirement did not complete exactly once: %v physical=%d", err, physical)
				}
			} else if c.retire(t.Context(), req) == nil || physical != tc.wantPhysical {
				t.Fatal("retried physical teardown")
			}
			read := RetainedReceiptRequest{original, strings.Repeat("9", 64), req.DeleteClaim, req.DeleteID}
			reply, err := c.receipt(t.Context(), read)
			if (err == nil) != tc.wantProof {
				t.Fatalf("unexpected receipt: %+v %v", reply, err)
			}
			if tc.wantProof {
				if recovered, err := readOnly.receipt(t.Context(), read); err != nil ||
					recovered.Statement.TerminalRecord != reply.Statement.TerminalRecord {
					t.Fatal("holding new writes obscured the retained terminal receipt", err)
				}
				repeat := testRequest(e, original, owner, enforcer)
				var ownerReceipt nativeidentity.DirProcessRetirementEnvelope
				if json.Unmarshal(repeat.Process, &ownerReceipt) != nil {
					t.Fatal("invalid owner fixture")
				}
				ownerReceipt.Statement.Challenge = read.Challenge
				ownerReceipt.Statement.CompletedAt = reply.Statement.CompletedAt.Add(-time.Second)
				ownerReceipt.Signature = signature(owner, ownerReceipt.Statement.Version, ownerReceipt.Statement)
				proof, err := nativeidentity.VerifyDirRetirement(canonical(ownerReceipt), canonical(reply), original, nativeidentity.DirRetirementTrust{
					OwnerKey: owner.Public().(ed25519.PublicKey), CustodianKey: keeper.Public().(ed25519.PublicKey),
					Challenge: read.Challenge, DeleteClaim: read.DeleteClaim, DeleteID: read.DeleteID,
					CheckpointSHA256: pins.head.CheckpointSHA256, CheckpointEpoch: pins.head.Epoch,
				}, time.Now())
				if err != nil || !proof.Matches(original, time.Now()) {
					t.Fatal("positive retained terminal receipt did not verify", err)
				}
			}
			read.Original.PreStart.Allocation.DiskSequence++
			if _, err := c.receipt(t.Context(), read); err == nil {
				t.Fatal("replacement generation qualified")
			}
		})
	}
}
