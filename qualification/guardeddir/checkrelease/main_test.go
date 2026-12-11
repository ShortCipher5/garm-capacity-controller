//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestArchivedHistoricalRetirementReceipts(t *testing.T) {
	ownerPub, owner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	storagePub, storage, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := func(v any) []byte {
		buf, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return buf
	}
	sign := func(key ed25519.PrivateKey, version string, statement any) string {
		return hex.EncodeToString(ed25519.Sign(key, append([]byte(version+"\x00"), raw(statement)...)))
	}
	h := func(c string) string { return strings.Repeat(c, 64) }
	uuid := func(i int) string { return fmt.Sprintf("11111111-1111-4111-8111-%012d", i) }
	a := nativeidentity.DirAllocation{Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: h("a"), RequestKey: h("a"),
		Controller: "controller", Host: "host-one", GroupID: uuid(1), RepositoryID: uuid(2), GARMPoolID: uuid(3),
		NativeProject: "default", NativePool: "guarded", NativeServerKey: h("b"), NativeOrigin: h("c"), NativeScope: h("d"), DomainID: h("e"),
		PolicyDigest: h("f"), OwnerIncarnation: h("1"), OwnerScopeSHA256: h("2"), BootID: uuid(4), KernelRelease: "6.12.1-test", MountNamespaceInode: 10,
		BackingDirectory: nativeidentity.DirMount{MountID: 10, Inode: 19, DeviceMajor: 253},
		BackingFile:      nativeidentity.DirMount{MountID: 10, Inode: 20, DeviceMajor: 253}, SourceDirectory: nativeidentity.DirMount{MountID: 11, Inode: 23, DeviceMajor: 7, DeviceMinor: 9},
		FilesystemUUID: uuid(5), LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30}
	o := nativeidentity.DirIncarnation{PreStart: nativeidentity.DirPreStart{Allocation: a, ParentClaim: h("1"), CreateClaim: h("2"), CreateOperation: uuid(6),
		ResourceID: uuid(7), Root: nativeidentity.DirMount{MountID: 11, Inode: 31, DeviceMajor: 7, DeviceMinor: 9}, NativeName: "runner-abc"},
		StartClaim: h("3"), StartOperation: uuid(8), RootGeneration: a.FilesystemUUID, PIDNamespaceInode: 30, CgroupInode: 45}
	if !o.Valid() {
		t.Fatal("invalid test original")
	}
	at := time.Date(2024, 4, 23, 12, 30, 0, 0, time.UTC)
	d := nativeidentity.DirRetainedProcess{Version: nativeidentity.DirRetainedProcessVersion, OriginalSHA256: o.Digest(), DeleteClaim: h("4"), DeleteID: uuid(9), CompletedAt: at.Add(-time.Minute)}
	p := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion, StorageBackend: a.StorageBackend, OriginalSHA256: o.Digest(),
		DeleteClaim: d.DeleteClaim, DeleteOperation: d.DeleteID, DeleteOutcome: "succeeded", ResourceID: o.PreStart.ResourceID, CgroupInode: o.CgroupInode, PIDNamespaceInode: o.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: d.TerminalRecord(), Challenge: h("5"), CompletedAt: d.CompletedAt, ObservedAt: at, ExpiresAt: at.Add(5 * time.Second)}
	cp := writeranchor.Head{Epoch: 5, CheckpointSHA256: h("7")}
	s := nativeidentity.DirStorageRetirement{Version: nativeidentity.DirStorageRetirementVersion, StorageBackend: a.StorageBackend, OriginalSHA256: o.Digest(), AllocationSHA256: a.Digest(),
		PolicyGeneration: 2, ExclusionPolicySHA: h("8"), DeleteClaim: d.DeleteClaim, DeleteOperation: d.DeleteID, LoopIndex: a.LoopIndex, OriginalDiskSeq: a.DiskSequence,
		LoopResult: nativeidentity.DirLoopWithdrawn, BackingResult: nativeidentity.DirBackingRetired, SurvivingReferences: nativeidentity.DirSurvivingReferencesNone, TerminalRecord: h("9"),
		CheckpointSHA256: cp.CheckpointSHA256, CheckpointEpoch: cp.Epoch, Challenge: p.Challenge, CompletedAt: at.Add(-time.Second), ObservedAt: at, ExpiresAt: p.ExpiresAt}
	receipt := releaseRecord{Original: o, Delete: admission.DirDeleteRecord{Claim: d.DeleteClaim, Operation: d.DeleteID, ProcessRecord: d.TerminalRecord(),
		RetainedProcess: raw(nativeidentity.DirRetainedProcessEnvelope{Statement: d, Signature: sign(owner, d.Version, d)})},
		Request: admission.Request{Key: h("6"), Pool: a.GARMPoolID, Host: a.Host, Resources: admission.Resources{Runners: 1}}, Checkpoint: cp,
		Owner:   raw(nativeidentity.DirProcessRetirementEnvelope{Statement: p, Signature: sign(owner, p.Version, p)}),
		Storage: raw(nativeidentity.DirStorageRetirementEnvelope{Statement: s, Signature: sign(storage, s.Version, s)})}
	receipt.ReleaseKey = fmt.Sprintf("%x", sha256.Sum256(append([]byte("garm-native-dir-release/v1\x00"), raw(a.RequestKey)...)))
	record := raw(receipt)
	b := binding{RequestKey: receipt.Request.Key, OriginalSHA: o.Digest(),
		OwnerKey: hex.EncodeToString(ownerPub), StorageKey: hex.EncodeToString(storagePub), Checkpoint: cp, PolicyGeneration: s.PolicyGeneration, PolicySHA: s.ExclusionPolicySHA}
	digest := fmt.Sprintf("%x", sha256.Sum256(record))
	if err := verify(record, b, digest, at); err != nil {
		t.Fatal(err)
	}
	if verify(record, b, digest, at.Add(time.Hour)) == nil || verify(record, b, h("1"), at) == nil {
		t.Fatal("accepted expired or altered record")
	}
	root := t.TempDir()
	path := filepath.Join(root, "snapshot.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`PRAGMA application_id=0x47434331; PRAGMA user_version=33;
	   CREATE TABLE releases(request_key TEXT,record BLOB,absence_digest TEXT,released_at TEXT);
	   CREATE TABLE audit(sequence INTEGER,kind TEXT,request_key TEXT,recorded_at TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	stamp := at.Format(time.RFC3339Nano)
	if _, err = db.Exec("INSERT INTO releases VALUES(?,?,?,?)", b.RequestKey, record, digest, stamp); err != nil {
		t.Fatal(err)
	}
	addAudit := func(id int) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO audit VALUES(?,'released_guarded_dir_original',?,?)", id, b.RequestKey, stamp); err != nil {
			t.Fatal(err)
		}
	}
	addAudit(42)
	bindingPath := filepath.Join(root, "independent.json")
	if err := os.WriteFile(bindingPath, raw(b), 0600); err != nil {
		t.Fatal(err)
	}
	filesBefore, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := check([]string{path, bindingPath}); err != nil {
		t.Fatal(err)
	}
	filesAfter, err := os.ReadDir(root)
	if err != nil || len(filesAfter) != len(filesBefore) {
		t.Fatal("review created sidecars", err)
	}
	addAudit(43)
	if review(path, b) == nil {
		t.Fatal("accepted duplicate audit")
	}

	for name, change := range map[string]func(*binding){
		"foreign original":                             func(v *binding) { v.OriginalSHA = h("4") },
		"foreign custody key":                          func(v *binding) { v.StorageKey = v.OwnerKey },
		"superseded checkpoint":                        func(v *binding) { v.Checkpoint.Epoch++ },
		"foreign policy":                               func(v *binding) { v.PolicyGeneration++ },
		"allocation key substituted for stock request": func(v *binding) { v.RequestKey = a.RequestKey },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			change(&changed)
			if verify(record, changed, digest, at) == nil {
				t.Fatal("accepted invalid archive")
			}
		})
	}
}
