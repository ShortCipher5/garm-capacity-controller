//go:build linux

package dircapsule

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func ownerAttachmentAllocation() nativeidentity.DirAllocation {
	h := func(ch string) string { return strings.Repeat(ch, 64) }
	return nativeidentity.DirAllocation{
		Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend,
		StorageLayout: nativeidentity.DirCapsuleLayout, ID: h("a"), RequestKey: h("a"), Controller: "test", Host: "test",
		RepositoryID: "11111111-1111-4111-8111-111111111111", GARMPoolID: "22222222-2222-4222-8222-222222222222",
		GroupID: "33333333-3333-4333-8333-333333333333", NativeProject: "default", NativePool: "dir",
		NativeServerKey: h("b"), NativeOrigin: h("c"), NativeScope: h("d"), DomainID: h("e"), PolicyDigest: h("f"),
		OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"), BootID: "44444444-4444-4444-8444-444444444444",
		KernelRelease: "6.12.0", MountNamespaceInode: 5,
		BackingDirectory: nativeidentity.DirMount{MountID: 10, Inode: 2, DeviceMajor: 8},
		BackingFile:      nativeidentity.DirMount{MountID: 10, Inode: 3, DeviceMajor: 8},
		SourceDirectory:  nativeidentity.DirMount{MountID: 11, Inode: 2, DeviceMajor: 7, DeviceMinor: 4},
		LoopIndex:        4, DiskSequence: 30, FilesystemUUID: "55555555-5555-4555-8555-555555555555", AllocatedBytes: 1 << 20,
	}
}

func TestOwnerRolesAndOriginalRegistration(t *testing.T) {
	seed, owner, settlement := testsupport.NativeTLS(t, http.NotFoundHandler())
	authorityTLS := seed.TLS.Clone()
	authorityTLS.RootCAs = owner.RootCAs
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	allocation := ownerAttachmentAllocation()
	reg := nativeidentity.DirStockRegistration{AllocationSHA256: allocation.Digest(), RunnerName: "original", RunnerID: 24}
	pre := nativeidentity.DirPreStart{Allocation: allocation, NativeName: reg.RunnerName, Root: allocation.SourceDirectory,
		ParentClaim: strings.Repeat("3", 64), CreateClaim: strings.Repeat("4", 64), CreateOperation: "66666666-6666-4666-8666-666666666666",
		ResourceID: "77777777-7777-4777-8777-777777777777"}
	pre.Root.Inode++
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32))
	pin := dirintake.ContinuityPin{PublicKeyHex: hex.EncodeToString(signer.Public().(ed25519.PublicKey)),
		LeaseID: strings.Repeat("5", 64), EnforcementSHA256: strings.Repeat("6", 64)}
	proof := &authority{pin: pin, binding: dirintake.BindContinuity(allocation, 0, ""), key: signer,
		start: time.Now().Add(-time.Second), now: time.Now, live: func(context.Context) bool { return true }}
	writes := 0
	srv, err := (OwnerListener{Listen: ln.Addr().String(), TLS: authorityTLS, OwnerSPKI: dirintake.TLSServerPin(owner),
		SettlementSPKI: dirintake.TLSServerPin(settlement)}).server(reg.AllocationSHA256,
		func(context.Context) (nativeapi.DirCapsuleAttachment, error) {
			proof.mu.Lock()
			defer proof.mu.Unlock()
			return nativeapi.DirCapsuleAttachment{AllocationSHA256: allocation.Digest(), Runner: proof.binding.RunnerName,
				RunnerID: proof.binding.RunnerID, EgressLive: true}, nil
		},
		func(ctx context.Context, got nativeidentity.DirStockRegistration) error {
			return proof.register(ctx, allocation, got, func() error {
				if got != reg {
					return ErrAttachment
				}
				writes++
				return nil
			})
		},
		func(_ context.Context, got nativeidentity.DirPreStart) (string, error) {
			if got != pre {
				return "", ErrAttachment
			}
			return strings.Repeat("a", 64), nil
		})
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	endpoint := "https://" + ln.Addr().String()
	ownerClient, err := NewAttachmentClient(endpoint, dirintake.TLSServerPin(authorityTLS), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient.Close()
	brokerClient, err := NewAttachmentClient(endpoint, dirintake.TLSServerPin(authorityTLS), settlement)
	if err != nil {
		t.Fatal(err)
	}
	defer brokerClient.Close()
	query := dirintake.ContinuityRequest{Binding: dirintake.BindContinuity(allocation, reg.RunnerID, reg.RunnerName),
		LeaseID: pin.LeaseID, EnforcementSHA256: pin.EnforcementSHA256, Challenge: strings.Repeat("8", 64)}
	if _, err := proof.read(t.Context(), query); err == nil {
		t.Fatal("continuity was issued before authentic stock registration")
	}
	if err := brokerClient.Register(t.Context(), reg); err == nil {
		t.Fatal("settlement reader bound a new registration")
	}
	for range 2 {
		if err := ownerClient.Register(t.Context(), reg); err != nil {
			t.Fatal(err)
		}
	}
	replacement := reg
	replacement.RunnerID++
	if err := ownerClient.Register(t.Context(), replacement); err == nil {
		t.Fatal("same-name replacement rebound the authority")
	}
	read, err := ownerClient.Read(t.Context(), reg.AllocationSHA256)
	if err != nil || read.RunnerID != reg.RunnerID || read.Runner != reg.RunnerName {
		t.Fatalf("the original registration was lost: %+v %v", read, err)
	}
	proof.mu.Lock()
	n := writes
	proof.mu.Unlock()
	if n != 1 {
		t.Fatalf("registration durable writes: %d", n)
	}
	opening, err := proof.read(t.Context(), query)
	if err != nil || pin.VerifyOpening(&opening, query.Binding, time.Now().UTC()) != nil {
		t.Fatalf("original opening was rejected: %v", err)
	}
	if _, err := ownerClient.ReadSettlement(t.Context(), pre); err == nil {
		t.Fatal("owner used the broker-only settlement route")
	}
	if got, err := brokerClient.ReadSettlement(t.Context(), pre); err != nil || !digest(got) {
		t.Fatalf("settlement reader lost the exact corroboration: %q %v", got, err)
	}
}

func TestCapsuleExportMustBePrivateAndUnique(t *testing.T) {
	mount := "15 12 7:4 / " + StoragePath + " rw"
	fs := " - ext4 /dev/loop4 rw\n"
	if !privateCapsuleExport(mount + fs) {
		t.Fatal("refused the private original export")
	}
	for _, unknown := range []string{
		"", mount + " shared:7" + fs, mount + " master:7" + fs,
		mount + fs + mount + fs, mount + " - tmpfs tmpfs rw\n",
	} {
		if privateCapsuleExport(unknown) {
			t.Fatalf("accepted unprotected export %q", unknown)
		}
	}
}
