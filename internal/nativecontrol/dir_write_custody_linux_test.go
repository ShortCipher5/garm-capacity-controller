package nativecontrol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestGuardedDirWriteSpendSurvivesLostAcknowledgments(t *testing.T) {
	digest := func(v string) string { return strings.Repeat(v, 64) }
	a := nativeidentity.DirAllocation{
		Version: nativeidentity.DirAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: digest("a"), RequestKey: digest("b"),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: "22222222-2222-4222-8222-222222222222",
		GARMPoolID: "33333333-3333-4333-8333-333333333333", Controller: "controller", Host: "host", NativeProject: "private", NativePool: "isolated",
		NativeServerKey: digest("c"), NativeOrigin: digest("d"), NativeScope: digest("e"), DomainID: digest("f"), PolicyDigest: digest("6"),
		OwnerIncarnation: digest("1"), OwnerScopeSHA256: digest("2"), BootID: "44444444-4444-4444-8444-444444444444",
		KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253},
		SourceDirectory:  nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID:   "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
	for _, custodyAckLost := range []bool{false, true} {
		name := "native_ack_lost"
		if custodyAckLost {
			name = "custody_ack_lost"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			private := filepath.Join(t.TempDir(), "custody")
			if err := os.Mkdir(private, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(private, "attempts.db")
			binding := writeranchor.Binding{Authority: digest("3"), Scope: digest("4"), Lineage: digest("5")}
			head := writeranchor.Head{Epoch: 1, CheckpointSHA256: digest("6")}
			if err := writeranchor.Initialize(ctx, path, binding, head); err != nil {
				t.Fatal(err)
			}
			store, err := writeranchor.Open(ctx, path, binding, true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			calls := 0
			attempt := DirWriteAttempt{Phase: "create", Allocation: a, Claim: digest("7"), DispatchHash: digest("8")}
			dispatch := func(context.Context) error { calls++; return errors.New("native outcome uncertain") }
			var retained writeranchor.Head
			spend := func(ctx context.Context, req writeranchor.RetirementSpend) (writeranchor.Head, error) {
				next, err := store.SpendRetirement(ctx, binding, req)
				if err == nil {
					retained = next
				}
				if custodyAckLost && err == nil {
					return writeranchor.Head{}, writeranchor.ErrUncertain
				}
				return next, err
			}
			if _, err := dispatchDirWrite(ctx, spend, head, attempt, fixtureDirWritePreflight, dispatch); err == nil || retained.Epoch != 2 {
				t.Fatalf("ambiguous original outcome: %+v %v", retained, err)
			}
			if custodyAckLost && calls != 0 || !custodyAckLost && calls != 1 {
				t.Fatalf("dispatched %d times", calls)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = writeranchor.Open(ctx, path, binding, true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			attempt.Allocation.OwnerIncarnation = digest("c")
			attempt.Allocation.ID = digest("d")
			attempt.Claim = digest("f")
			before := calls
			if _, err := dispatchDirWrite(ctx, spend, retained, attempt, fixtureDirWritePreflight, dispatch); err == nil || calls != before {
				t.Fatal("recreated claim opened a second physical attempt")
			}
		})
	}
}

func fixtureDirWritePreflight(_ context.Context, attempt DirWriteAttempt) (nativeidentity.DirWriteAuthorization, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	writer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	challenge := strings.Repeat("9", 64)
	now := time.Now().UTC()
	h := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: attempt.Allocation.Digest(), BackingDirectory: attempt.Allocation.BackingDirectory, AvailableBytes: 1 << 40,
		Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
	ht, _ := json.Marshal(h)
	hraw, _ := json.Marshal(nativeidentity.DirHeadroomEnvelope{Statement: h, Signature: hex.EncodeToString(ed25519.Sign(keeper, append([]byte(nativeidentity.DirHeadroomVersion+"\x00"), ht...)))})
	headroom, err := nativeidentity.VerifyDirHeadroom(hraw, keeper.Public().(ed25519.PublicKey), challenge, now)
	if err != nil {
		return nativeidentity.DirWriteAuthorization{}, nativeidentity.DirCustodyLease{}, headroom, err
	}
	s := nativeidentity.DirWriteStatement{Version: nativeidentity.DirWriteVersion, StorageBackend: nativeidentity.DirStorageBackend,
		Phase: attempt.Phase, OriginalSHA256: attempt.Allocation.Digest(), ClaimSHA256: attempt.Claim, DispatchSHA256: attempt.DispatchHash, HeadroomSHA256: headroom.Digest(),
		Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(15 * time.Second)}
	l := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: attempt.Allocation.Digest(), Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(15 * time.Second)}
	st, _ := json.Marshal(s)
	lt, _ := json.Marshal(l)
	sraw, _ := json.Marshal(nativeidentity.DirWriteEnvelope{Statement: s, Signature: hex.EncodeToString(ed25519.Sign(writer, append([]byte(nativeidentity.DirWriteSignatureDomain), st...)))})
	lraw, _ := json.Marshal(nativeidentity.DirLeaseEnvelope{Statement: l, Signature: hex.EncodeToString(ed25519.Sign(keeper, append([]byte(nativeidentity.DirLeaseSignatureDomain), lt...)))})
	auth, err := nativeidentity.VerifyDirWriteAuthorization(sraw, writer.Public().(ed25519.PublicKey), challenge, now)
	if err != nil {
		return auth, nativeidentity.DirCustodyLease{}, headroom, err
	}
	lease, err := nativeidentity.VerifyDirCustodyLease(lraw, keeper.Public().(ed25519.PublicKey), challenge, now)
	return auth, lease, headroom, err
}
