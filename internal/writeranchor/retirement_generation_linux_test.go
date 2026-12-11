//go:build linux

package writeranchor

import (
	"crypto/ed25519"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func keeperGenerationAllocation() nativeidentity.DirAllocation {
	return nativeidentity.DirAllocation{Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, ID: repeated("1"), RequestKey: repeated("1"), Controller: "test", Host: "host", GroupID: "22222222-2222-4222-8222-222222222222", RepositoryID: "11111111-1111-4111-8111-111111111111", GARMPoolID: "33333333-3333-4333-8333-333333333333", NativeProject: "default", NativePool: "test", NativeServerKey: repeated("a"), NativeOrigin: repeated("b"), NativeScope: repeated("c"), DomainID: repeated("d"), PolicyDigest: repeated("e"), OwnerIncarnation: repeated("f"), OwnerScopeSHA256: repeated("2"), BootID: "44444444-4444-4444-8444-444444444444", KernelRelease: "6.12.1-fixture", MountNamespaceInode: 1, BackingDirectory: nativeidentity.DirMount{MountID: 19, Inode: 80, DeviceMajor: 253}, BackingFile: nativeidentity.DirMount{MountID: 19, Inode: 82, DeviceMajor: 253}, SourceDirectory: nativeidentity.DirMount{MountID: 20, Inode: 2, DeviceMajor: 7, DeviceMinor: 9}, FilesystemUUID: "55555555-5555-4555-8555-555555555555", LoopIndex: 9, DiskSequence: 33, AllocatedBytes: 1 << 30}
}

func TestRetirementGenerationReceiptReplayAndIsolation(t *testing.T) {
	// Load the SQLite engine before testing the production transaction deadline
	// on slower standalone kernel fixtures.
	warm, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := warm.ExecContext(t.Context(), schema); err != nil {
		t.Fatal(err)
	}
	warm.Close()
	for _, role := range []string{RetirementRoleNative, RetirementRoleStorage} {
		t.Run(role, func(t *testing.T) {
			ctx := t.Context()
			original := keeperGenerationAllocation()
			original.OwnerScopeSHA256 = repeated("b")
			next := original
			next.ID = repeated("c")
			next.RequestKey = next.ID
			next.DomainID = repeated("8")
			next.OwnerIncarnation = repeated("9")
			next.OwnerScopeSHA256 = repeated("e")
			next.NativeServerKey = repeated("7")
			next.BackingFile.Inode++
			next.SourceDirectory.MountID++
			next.FilesystemUUID = "66666666-6666-4666-8666-666666666666"
			path, binding, first, journal := fixture(t)
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			e := RetirementEnrollment{Binding: binding, OwnerSPKISHA256: repeated("3"), OwnerGeneration: original.OwnerIncarnation}
			privateDir := func() string {
				dir := t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
				return dir
			}
			cfg := RetirementGenerationConfig{Journal: path, HeadStore: filepath.Join(privateDir(), "head.db"), Receipts: privateDir(), Enrollment: e, HeadAuthority: repeated("5"), HeadLineage: repeated("6"), OriginalHead: first, Role: role, WriterKey: pub}
			hb, err := RetirementHeadBinding(e, cfg.HeadAuthority, cfg.HeadLineage)
			if err != nil {
				t.Fatal(err)
			}
			if err := Initialize(ctx, cfg.HeadStore, hb, first); err != nil {
				t.Fatal(err)
			}
			if j, h, err := cfg.OpenGeneration(ctx, 1, nativeidentity.DirAllocation{}, original, GenerationTerminal{}); err == nil {
				j.Close()
				h.Close()
				t.Fatal("production entry point accepted journal and monotonic head on the same device")
			}
			// The normal test sandbox supplies one persistent writable device. Exercise
			// two genuine independently bound SQLite databases, substituting only the
			// device predicate. A site can provide a separately mounted test head below.
			g := retirementGeneration{cfg, func(j, h *Store) bool { return j.path != h.path && j.binding != h.binding }}
			if dir := os.Getenv("GARM_TEST_INDEPENDENT_RETIREMENT_HEAD_DIR"); dir != "" {
				hd, err := os.MkdirTemp(dir, "keeper-generation-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(hd) })
				g.HeadStore = filepath.Join(hd, "head.db")
				if err := Initialize(ctx, g.HeadStore, hb, first); err != nil {
					t.Fatal(err)
				}
				g.separateDevices = separateRetirementDevices
			}
			old, heads, err := g.openGeneration(ctx, 1, nativeidentity.DirAllocation{}, original, GenerationTerminal{})
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			defer heads.Close()
			spend := RetirementSpend{ExpectedHead: first, Allocation: retirementHash("native-dir-write-allocation/v1", original.RequestKey, "delete"), Incarnation: GuardedDirWriteCommitment(repeated("7"), repeated("8"), repeated("9")), Generation: original.OwnerIncarnation}
			if role == RetirementRoleStorage {
				spend.Allocation = repeated("2")
			}
			meta := retirementTransition{Kind: "spend", Spend: spend, Previous: first}
			if err := stageRetirementTransition(g.Receipts, binding, meta); err != nil {
				t.Fatal(err)
			}
			terminal, err := journal.SpendRetirement(ctx, binding, spend)
			if err != nil {
				t.Fatal(err)
			}
			data := GenerationRelease{Epoch: 1, Allocation: original.Digest(), RequestKey: original.RequestKey, ReleaseKey: repeated("2"), Sequence: 42, StorageCheckpoint: terminal, NativeDeleteAttempt: spend.Incarnation}
			sign := func(d GenerationRelease) GenerationTerminal {
				v, err := SignGenerationTerminal(d, key)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			proof := sign(data)
			held := func(prev, a nativeidentity.DirAllocation, p GenerationTerminal) {
				t.Helper()
				j, h, err := g.openGeneration(ctx, 2, prev, a, p)
				if err == nil {
					j.Close()
					h.Close()
					t.Fatal("unsafe rotation accepted")
				}
			}
			held(original, next, proof)
			if err := heads.AdvanceRetirementHead(ctx, binding, e.OwnerGeneration, first, terminal); err != nil {
				t.Fatal(err)
			}
			wrong := data
			if role == RetirementRoleNative {
				wrong.NativeDeleteAttempt = repeated("b")
			} else {
				wrong.StorageCheckpoint = first
			}
			held(original, next, sign(wrong))
			forged := proof
			forged.Release.Sequence++
			held(original, next, forged)
			other := next
			other.RepositoryID = original.GroupID
			held(original, other, proof)
			held(next, original, proof)
			if j, h, err := g.openGeneration(ctx, 3, original, next, proof); err == nil {
				j.Close()
				h.Close()
				t.Fatal("skipped predecessor")
			}
			if _, err := os.Stat(generationFile(g.Journal, 2)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed evidence created successor storage", err)
			}
			// Simulate a crash after only the successor journal reached disk.
			genesis, err := GenerationRetirementHead(binding, role, original, next, 2)
			if err != nil {
				t.Fatal(err)
			}
			nextBinding := g.ForAllocation(next).Binding
			if role == RetirementRoleNative && nextBinding.Scope != next.OwnerScopeSHA256 {
				t.Fatal("native successor not bound to its current owner scope")
			}
			if err := Initialize(ctx, generationFile(g.Journal, 2), nextBinding, genesis); err != nil {
				t.Fatal(err)
			}
			j, h, err := g.openGeneration(ctx, 2, original, next, proof)
			if err != nil {
				t.Fatal(err)
			}
			successor := spend
			successor.ExpectedHead = genesis
			successor.Generation = next.OwnerIncarnation
			successor.Allocation = repeated("8")
			advanced, err := j.SpendRetirement(ctx, nextBinding, successor)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.AdvanceRetirementHead(ctx, nextBinding, successor.Generation, genesis, advanced); err != nil {
				t.Fatal(err)
			}
			j.Close()
			h.Close()
			j, h, err = g.openGeneration(ctx, 2, original, next, proof)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := h.CurrentRetirementHead(ctx, nextBinding, next.OwnerIncarnation); err != nil || got != advanced {
				t.Fatal("replay discarded successor checkpoint", got, err)
			}
			if _, err := j.SpendRetirement(ctx, nextBinding, successor); err == nil {
				t.Fatal("replay granted duplicate spend")
			}
			j.Close()
			h.Close()
			other = next
			other.NativeScope = repeated("e")
			held(original, other, proof)
			if err := os.Remove(generationFile(g.Journal, 2)); err != nil {
				t.Fatal(err)
			}
			held(original, next, proof)
			if _, err := os.Stat(generationFile(g.Journal, 2)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("sealed missing journal was silently re-created")
			}
			if got, err := old.Published(ctx); err != nil || got != terminal {
				t.Fatal("original journal no longer available", got, err)
			}
		})
	}
}
