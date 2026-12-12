//go:build linux

package lanebirth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixtureWriter struct {
	proof  writeranchor.GenerationTerminal
	rows   map[string]admission.DirLaneReservation
	status tier1writer.DirLaneAuthority
}

func (w fixtureWriter) ReadDirLaneAuthority(context.Context) (tier1writer.DirLaneAuthority, error) {
	return w.status, nil
}
func (w fixtureWriter) ReadDirLaneStatus(_ context.Context, req tier1writer.GuardedDirLaneStatusRequest) (admission.DirLaneReservation, error) {
	return w.rows[req.RequestKey], nil
}

func (w fixtureWriter) ReadDirLaneTerminal(_ context.Context, in tier1writer.GuardedDirLaneTerminalRequest) (writeranchor.GenerationTerminal, error) {
	return w.proof, nil
}

type lostAckFence struct {
	*dirfence.Service
	calls int
}

func (f *lostAckFence) Promote(ctx context.Context, previous string, next nativeidentity.DirAllocation) (dirfence.GenerationRecord, error) {
	f.calls++
	_, err := f.Service.Promote(ctx, previous, next)
	if err != nil {
		return dirfence.GenerationRecord{}, err
	}
	return dirfence.GenerationRecord{}, errors.New("lost acknowledgement")
}
func TestHostBirthRequiresExactReleaseAndRecoversCommittedFence(t *testing.T) {
	testHostBirth(t, false)
}

func TestHostBirthTransfersPreparedBackingWithoutFallback(t *testing.T) {
	testHostBirth(t, true)
}

func testHostBirth(t *testing.T, prepared bool) {
	ctx := context.Background()
	root := os.Getenv("GARM_TEST_PROTECTED_DIR")
	if root == "" {
		root = "."
	}
	dir, err := os.MkdirTemp(root, ".host-generation-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"journal", "state"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	first := laneprovision.LaneKey{Controller: "controller", GroupID: "22222222-2222-4222-8222-222222222222", Host: "host", Epoch: 1}
	next := first
	next.Epoch = 2
	pool := "33333333-3333-4333-8333-333333333333"
	if prepared {
		first.Pool, next.Pool = pool, pool
	}
	hash := func(s string) string { return strings.Repeat(s, 64) }
	a := nativeidentity.DirAllocation{Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: first.AllocationID(), RequestKey: first.AllocationID(), Controller: first.Controller, Host: first.Host, GroupID: first.GroupID, RepositoryID: "11111111-1111-4111-8111-111111111111", GARMPoolID: pool, NativeProject: "default", NativePool: "guarded", NativeServerKey: hash("a"), NativeOrigin: hash("b"), NativeScope: hash("c"), DomainID: hash("d"), PolicyDigest: hash("e"), OwnerIncarnation: hash("f"), OwnerScopeSHA256: hash("2"), BootID: "44444444-4444-4444-8444-444444444444", KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1, BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253}, BackingFile: nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253}, SourceDirectory: nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9}, FilesystemUUID: "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30}
	b := a
	b.ID = next.AllocationID()
	b.RequestKey = b.ID
	b.DomainID = hash("1")
	b.NativeServerKey = hash("2")
	b.OwnerIncarnation = hash("3")
	b.OwnerScopeSHA256 = hash("4")
	b.FilesystemUUID = "66666666-6666-4666-8666-666666666666"
	b.SourceDirectory.MountID++
	b.BackingFile.Inode++
	cfg := dirfence.OpenConfig{Binding: writeranchor.Binding{Authority: hash("1"), Scope: hash("2"), Lineage: hash("3")}, StateDir: filepath.Join(dir, "state"), JournalPath: filepath.Join(dir, "journal", "fence.db")}
	rec, err := dirfence.Provision(ctx, dirfence.ProvisionConfig{Binding: cfg.Binding, StateDir: cfg.StateDir, JournalPath: cfg.JournalPath, Initial: a})
	if err != nil {
		t.Fatal(err)
	}
	cfg.PinnedHead = rec.Head
	service, err := dirfence.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	fence := &lostAckFence{Service: service}
	w := fixtureWriter{rows: map[string]admission.DirLaneReservation{}}
	w.status.Provisioning = true
	w.status.ControllerID = first.Controller
	w.status.Generation = 7
	row := func(key laneprovision.LaneKey, state string) admission.DirLaneReservation {
		return admission.DirLaneReservation{Generation: w.status.Generation, FrozenDiskMiB: int64(a.AllocatedBytes >> 20), LaneID: key.ReservationID(), RequestKey: key.AllocationID(), Host: key.Host, GroupID: key.GroupID, Controller: key.Controller, Epoch: key.Epoch, Pool: pool, State: state, RepositoryNumericID: 101, WorkflowDefinitionID: 200, WorkflowJobID: int64(key.Epoch) + 300}
	}
	w.rows[next.AllocationID()] = row(next, "reserved")
	w.rows[first.AllocationID()] = row(first, "consumed")
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	release := writeranchor.GenerationRelease{NativeDeleteAttempt: hash("9"), Epoch: 1, Allocation: a.Digest(), RequestKey: a.RequestKey, ReleaseKey: hash("a"), Sequence: 123, StorageCheckpoint: writeranchor.Head{Epoch: 3, CheckpointSHA256: hash("b")}}
	original, err := writeranchor.SignGenerationTerminal(release, signer)
	if err != nil {
		t.Fatal(err)
	}
	var published writeranchor.GenerationTerminal
	publish := func(_ string, proof writeranchor.GenerationTerminal) error {
		if !proof.Verify(1, a, pub) {
			t.Fatal("unexpected release")
		}
		published = proof
		return nil
	}
	effects := 0
	p := Platform{WriterPublicKey: pub, Writer: &w, Fence: fence, RepositoryNumericID: 101, Spec: dircustody.HostGenerationSpec{Storage: dircustody.AllocateSpec{AllocatedBytes: a.AllocatedBytes, Host: a.Host, GroupID: a.GroupID, Controller: a.Controller, RepositoryID: a.RepositoryID, GARMPoolID: pool}},
		Prepare: func(_ context.Context, s dircustody.HostGenerationSpec) (dircustody.AllocationResult, error) {
			if published != original {
				t.Fatal("prepared successor before publishing original terminal")
			}
			effects++
			if s.PreviousSHA256 != a.Digest() || s.Storage.AllocationID != b.ID {
				return dircustody.AllocationResult{}, ErrHeld
			}
			return dircustody.AllocationResult{Allocation: b}, nil
		}}
	if prepared {
		p.PoolScoped = true
		prepare := p.Prepare
		p.Prepare = func(context.Context, dircustody.HostGenerationSpec) (dircustody.AllocationResult, error) {
			t.Fatal("transferred reservation allocated ordinary storage")
			return dircustody.AllocationResult{}, ErrHeld
		}
		p.PrepareFromBacking = func(ctx context.Context, s dircustody.HostGenerationSpec, id, digest string) (dircustody.AllocationResult, error) {
			if id != hash("7") || digest != hash("8") {
				t.Fatal("wrong preparation or backing")
			}
			return prepare(ctx, s)
		}
	}
	stale := row(next, "reserved")
	stale.Generation--
	w.rows[next.AllocationID()] = stale
	if _, err := p.reservation(ctx, 7, next.AllocationID(), "reserved"); !errors.Is(err, ErrHeld) {
		t.Fatalf("accepted stale reservation generation: %v", err)
	}
	w.rows[next.AllocationID()] = row(next, "reserved")
	undersized := w.rows[next.AllocationID()]
	undersized.FrozenDiskMiB--
	w.rows[next.AllocationID()] = undersized
	if _, err := p.reservation(ctx, 7, next.AllocationID(), "reserved"); !errors.Is(err, ErrHeld) {
		t.Fatalf("backing larger than its retained charge: %v", err)
	}
	w.rows[next.AllocationID()] = row(next, "reserved")
	if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
		t.Fatal("unreleased predecessor allowed")
	}
	w.rows[first.AllocationID()] = row(first, "released")
	w.status.Provisioning = false
	if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
		t.Fatal("pause allowed staging")
	}
	w.status.Provisioning = true
	foreign := row(next, "reserved")
	foreign.Pool = "44444444-4444-4444-8444-444444444444"
	w.rows[b.ID] = foreign
	if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
		t.Fatal("foreign pool allowed")
	}
	w.rows[b.ID] = row(next, "reserved")
	if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
		t.Fatal("unsigned release authorized successor preparations")
	}
	wrong := release
	wrong.Allocation = b.Digest()
	w.proof, _ = writeranchor.SignGenerationTerminal(wrong, signer)
	if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
		t.Fatal("wrong signed release authorized successor preparations")
	}
	w.proof = original
	if _, err := p.birth(ctx, b.ID, func(string, writeranchor.GenerationTerminal) error { return ErrHeld }); err == nil || effects != 0 {
		t.Fatal("failed original publication permitted successor preparations")
	}
	if prepared {
		r := row(next, "reserved")
		r.PreparationID = hash("7")
		w.rows[b.ID] = r
		if _, err := p.birth(ctx, b.ID, publish); err == nil || effects != 0 {
			t.Fatal("incomplete transfer accepted")
		}
		r.BackingDigest = hash("8")
		w.rows[b.ID] = r
		disabled := p
		disabled.PrepareFromBacking = nil
		if _, err := disabled.birth(ctx, b.ID, publish); err == nil || effects != 0 {
			t.Fatal("disabled host fell back to ordinary birth")
		}
	}
	for i := 0; i < 2; i++ {
		got, err := p.birth(ctx, b.ID, publish)
		if err != nil || got.Allocation != b || fence.calls != 1 {
			t.Fatalf("replay %d got %v promotions %d", i, err, fence.calls)
		}
	}
	head, err := fence.Current(ctx)
	if err != nil || head.Allocation != b || head.PreviousAllocationSHA != a.Digest() {
		t.Fatal("independent fence not committed")
	}
}
