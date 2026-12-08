package nativeidentity

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func fixtureDirAllocation() DirAllocation {
	h := func(s string) string { return strings.Repeat(s, 64) }
	return DirAllocation{
		Version: DirAllocationVersion, StorageBackend: DirStorageBackend, ID: h("a"), RequestKey: h("b"),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GroupID: "22222222-2222-4222-8222-222222222222",
		GARMPoolID: "33333333-3333-4333-8333-333333333333", Controller: "controller", Host: "host",
		NativeProject: "private", NativePool: "isolated", NativeServerKey: h("c"), NativeOrigin: h("d"), NativeScope: h("e"),
		DomainID: h("f"), PolicyDigest: h("6"), OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"),
		BootID: "44444444-4444-4444-8444-444444444444", KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1,
		BackingDirectory: DirMount{MountID: 19, Inode: 80, DeviceMajor: 253},
		BackingFile:      DirMount{MountID: 19, Inode: 82, DeviceMajor: 253}, SourceDirectory: DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID: "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30,
	}
}

func TestDirCustodyLeaseMatchesOnlyNewAllocationAndOriginalPreStart(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	a := fixtureDirAllocation()
	original := DirPreStart{Allocation: a, ParentClaim: strings.Repeat("3", 64), CreateClaim: strings.Repeat("4", 64),
		CreateOperation: "66666666-6666-4666-8666-666666666666", ResourceID: "77777777-7777-4777-8777-777777777777",
		Root: DirMount{MountID: 20, Inode: 21, DeviceMajor: 7, DeviceMinor: 9}}
	if !original.Valid() {
		t.Fatal("invalid pre-start fixture")
	}
	challenge := strings.Repeat("5", 64)
	now := time.Now().UTC()
	statement := DirLeaseStatement{Version: DirLeaseVersion, StorageBackend: DirStorageBackend, Challenge: challenge,
		AllocationSHA256: a.Digest(), ObservedAt: now, ExpiresAt: now.Add(time.Second)}
	makeLease := func(s DirLeaseStatement) []byte {
		t.Helper()
		body, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var result []byte
		result, err = json.Marshal(DirLeaseEnvelope{s, hex.EncodeToString(ed25519.Sign(key, append([]byte(DirLeaseSignatureDomain), body...)))})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	create, err := VerifyDirCustodyLease(makeLease(statement), public, challenge, now)
	if err != nil || !create.PermitsCreate(a, now) || create.PermitsStart(original, now) {
		t.Fatalf("wrong CREATE authorization: %v", err)
	}
	statement.PreStartSHA256 = original.Digest()
	data := makeLease(statement)
	start, err := VerifyDirCustodyLease(data, public, challenge, now)
	if err != nil || !start.PermitsStart(original, now) || start.PermitsCreate(a, now) || start.PermitsStart(original, statement.ExpiresAt) {
		t.Fatalf("wrong START authorization: %v", err)
	}
	for _, mutate := range []func(*DirPreStart){
		func(o *DirPreStart) { o.ResourceID = a.FilesystemUUID },
		func(o *DirPreStart) { o.Allocation.OwnerIncarnation = a.ID },
		func(o *DirPreStart) { o.Allocation.DiskSequence++ },
		func(o *DirPreStart) { o.Root.Inode++ },
	} {
		other := original
		mutate(&other)
		if start.PermitsStart(other, now) {
			t.Fatal("changed original accepted")
		}
	}
	if _, err := VerifyDirCustodyLease(data, public, a.ID, now); err == nil {
		t.Fatal("replayed challenge accepted")
	}
	statement.StorageBackend = "zfs"
	if _, err := VerifyDirCustodyLease(makeLease(statement), public, challenge, now); err == nil {
		t.Fatal("foreign backend accepted even with a valid signature")
	}
}
