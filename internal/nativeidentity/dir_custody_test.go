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

func TestDirAllocationAcceptsDebianKernelRelease(t *testing.T) {
	a := fixtureDirAllocation()
	a.KernelRelease = "6.12.117+deb13-cloud-amd64"
	if !a.Valid() {
		t.Fatal("rejected the Debian 13 Linux 6.12 kernel release")
	}
	a.KernelRelease = "6.12.117/other"
	if a.Valid() {
		t.Fatal("accepted a kernel release with a path separator")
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

func TestDirAllocationDeviceMapperCapsuleValidation(t *testing.T) {
	base := fixtureDirAllocation()
	rawBase, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawBase), "device_mapper") {
		t.Fatalf("expected zero device_mapper to be omitted from JSON: %s", rawBase)
	}
	dmAlloc := base
	dmAlloc.DeviceMapper = DirDeviceMapper{
		Name:          "garm-dir-alloc-0001",
		UUID:          "GARM-DIR-44444444-4444-4444-8444-444444444444",
		DeviceMajor:   254,
		DeviceMinor:   3,
		DiskSequence:  77,
		LinearSectors: dmAlloc.AllocatedBytes / 512,
	}
	dmAlloc.SourceDirectory = DirMount{MountID: 20, Inode: 2, DeviceMajor: 254, DeviceMinor: 3}
	if !dmAlloc.Valid() {
		t.Fatal("valid dm-linear capsule allocation rejected")
	}
	rawDM, err := json.Marshal(dmAlloc)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DirAllocation
	if err := json.Unmarshal(rawDM, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != dmAlloc || decoded.Digest() != dmAlloc.Digest() {
		t.Fatal("dm-linear allocation failed value equality or digest stability across JSON round-trip")
	}
	for name, mutate := range map[string]func(*DirAllocation){
		"wrong_sectors":       func(a *DirAllocation) { a.DeviceMapper.LinearSectors-- },
		"loop_major_in_dm":    func(a *DirAllocation) { a.DeviceMapper.DeviceMajor = 7; a.SourceDirectory.DeviceMajor = 7 },
		"source_dev_mismatch": func(a *DirAllocation) { a.SourceDirectory.DeviceMinor++ },
		"zero_dm_diskseq":     func(a *DirAllocation) { a.DeviceMapper.DiskSequence = 0 },
		"same_dev_as_backing": func(a *DirAllocation) {
			a.DeviceMapper.DeviceMajor = a.BackingFile.DeviceMajor
			a.DeviceMapper.DeviceMinor = a.BackingFile.DeviceMinor
			a.SourceDirectory.DeviceMajor = a.BackingFile.DeviceMajor
			a.SourceDirectory.DeviceMinor = a.BackingFile.DeviceMinor
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := dmAlloc
			mutate(&bad)
			if bad.Valid() {
				t.Fatalf("invalid dm-linear allocation %s was accepted", name)
			}
		})
	}
}
