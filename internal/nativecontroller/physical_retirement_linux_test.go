//go:build linux

package nativecontroller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
)

func TestPhysicalRetirementRequiresZFSKernelAndStorageAbsenceAndReleasesOnce(t *testing.T) {
	ctx := context.Background()
	// This integration-style fixture exercises physical proof and release,
	// not elapsed-time refusal. Bound real mTLS and SQLite work under -race.
	f, owner, source := setupGuardedCreateFixtureWithBudget(t, "", 10*time.Second)

	created, err := f.c.ExecuteGuardedOriginal(ctx, f.plan, f.host, f.auth, f.digest, source)
	if err != nil {
		t.Fatalf("ExecuteGuardedOriginal failed: %v", err)
	}
	handle := created.Handle.Handle

	// The fixture job must start after this exact allocation's real guarded START
	// before its completion can be accepted for drain and fenced STOP/DELETE.
	if created.Physical.RecordedAt.IsZero() {
		t.Fatal("fixture did not retain the physical binding recorded after START")
	}
	startedAt := created.Physical.RecordedAt.Add(time.Nanosecond)
	completedAt := startedAt.Add(time.Nanosecond)
	var ghURL string
	ghServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/repos/example/disposable/actions/jobs/601" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"id":           601,
			"run_id":       99,
			"run_attempt":  1,
			"runner_id":    777,
			"runner_name":  "runner-test",
			"url":          ghURL + r.URL.Path,
			"run_url":      ghURL + "/repos/example/disposable/actions/runs/99",
			"status":       "completed",
			"conclusion":   "success",
			"started_at":   startedAt,
			"completed_at": completedAt,
		})
	}))
	t.Cleanup(ghServer.Close)
	ghURL = ghServer.URL
	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghServer.Certificate())
	repo := demandrepair.Repository{
		GarmID: "22222222-2222-4222-8222-222222222222",
		Host:   "github.com",
		Owner:  "example",
		Name:   "disposable",
	}
	ghClient, err := demandrepair.NewGitHub(ghServer.URL, "github.com", "token", func(context.Context, string) (string, error) {
		return "token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ghClient.Close)
	compObs, err := ghClient.ObserveJobLifecycle(ctx, repo, 601, source.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.RecordNativeJob(ctx, created.Physical.PermitID, compObs); err != nil {
		t.Fatal(err)
	}
	owner.mu.Lock()
	owner.journalRecordedAt = compObs.Record().ObservedAt.Add(time.Nanosecond)
	owner.mu.Unlock()

	if _, err := f.c.RetireFenced(ctx, f.auth, handle.String()); err != nil {
		t.Fatalf("RetireFenced failed: %v", err)
	}
	owner.mu.Lock()
	owner.proofNotFound = true
	owner.mu.Unlock()
	if _, err := f.c.ReleaseGuardedRetired(ctx, f.auth, handle); !errors.Is(err, ErrRetirementProofPending) {
		t.Fatalf("retirement proof endpoint 404 did not hold the slot awaiting proof: %v", err)
	}
	if _, found, err := f.s.LookupGuardedOriginalStockRelease(ctx, f.auth, handle); err != nil || found {
		t.Fatalf("proof 404 changed the release tombstone: found=%v err=%v", found, err)
	}
	owner.mu.Lock()
	owner.proofNotFound = false
	owner.mu.Unlock()

	// 1. Unsupported storage backend ("dir", "btrfs") is refused as unqualified.
	owner.mu.Lock()
	owner.proofMutator = func(d *nativeretained.PhysicalProofDescriptor) {
		d.StorageBackend = "dir"
	}
	owner.mu.Unlock()
	if _, err := f.c.ReleaseGuardedRetired(ctx, f.auth, handle); !errors.Is(err, admission.ErrUnqualifiedStorageBackend) {
		t.Fatalf("expected ErrUnqualifiedStorageBackend for non-ZFS backend, got %v", err)
	}

	// 2. Incomplete kernel/storage proofs (404/DELETE alone without cgroup removal, namespace termination, dataset absence, or pool freeing==0) are refused.
	for _, bad := range []struct {
		name   string
		mutate func(*nativeretained.PhysicalProofDescriptor)
	}{
		{"cgroup-still-present", func(d *nativeretained.PhysicalProofDescriptor) { d.CgroupRemoved = false }},
		{"wrong-cgroup-inode", func(d *nativeretained.PhysicalProofDescriptor) { d.CgroupInode = 12345 }},
		{"namespace-not-terminated", func(d *nativeretained.PhysicalProofDescriptor) { d.NamespaceTerminated = false }},
		{"wrong-namespace-inode", func(d *nativeretained.PhysicalProofDescriptor) { d.NamespaceInode = 12345 }},
		{"instance-still-present", func(d *nativeretained.PhysicalProofDescriptor) { d.InstanceAbsent = false }},
		{"dataset-still-present", func(d *nativeretained.PhysicalProofDescriptor) { d.DatasetIdentityAbsent = false }},
		{"pool-still-freeing", func(d *nativeretained.PhysicalProofDescriptor) { d.PoolFreeingBytes = 4096 }},
		{"pre-challenge-storage", func(d *nativeretained.PhysicalProofDescriptor) {
			d.StorageObservedAt = d.IssuedAt.Add(-time.Millisecond)
		}},
		{"old-dataset-absence", func(d *nativeretained.PhysicalProofDescriptor) {
			d.CgroupObservedAt = d.DatasetObservedAt.Add(time.Millisecond)
		}},
		{"pool-overflow", func(d *nativeretained.PhysicalProofDescriptor) { d.PoolAllocatedBytes = ^uint64(0) }},
		{"impossible-free-space", func(d *nativeretained.PhysicalProofDescriptor) { d.PoolFreeBytes = d.PoolSizeBytes }},
		{"wrong-generation", func(d *nativeretained.PhysicalProofDescriptor) {
			d.Original.Generation = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		}},
	} {
		owner.mu.Lock()
		owner.proofMutator = bad.mutate
		owner.mu.Unlock()
		if _, err := f.c.ReleaseGuardedRetired(ctx, f.auth, handle); err == nil {
			t.Fatalf("%s: incomplete physical proof unexpectedly released slot", bad.name)
		}
		snap, err := f.s.Snapshot(ctx)
		if err != nil || snap.Allocated.Global.Runners != 1 {
			t.Fatalf("%s: charge altered on rejected proof: %+v", bad.name, snap.Allocated.Global)
		}
	}

	// 3. Exact authenticated ZFS physical proof releases the single slot once.
	owner.mu.Lock()
	owner.proofMutator = nil
	owner.mu.Unlock()
	backupDir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(backupDir, "backup.db")
	restoredPath := filepath.Join(backupDir, "restored.db")
	if err := f.s.BackupSQLite(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := admission.RestoreSQLite(ctx, backup, restoredPath); err != nil {
		t.Fatal(err)
	}
	restored, err := admission.OpenSQLite(restoredPath, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restored.Close() })
	observeProof := func() nativeretained.PhysicalProofObservation {
		t.Helper()
		proof, err := f.c.ObservePhysicalRetirement(ctx, f.auth, handle)
		if err != nil {
			t.Fatalf("ObservePhysicalRetirement failed: %v", err)
		}
		return proof
	}
	if _, err := restored.ReleaseGuardedOriginalStockRunner(ctx, f.auth, handle, observeProof()); !errors.Is(err, admission.ErrStockRelease) {
		t.Fatalf("restored test ledger did not refuse release on its restored lineage: %v", err)
	}
	if before, err := restored.Snapshot(ctx); err != nil || before.Ready || before.Allocated.Global.Runners != 1 {
		t.Fatalf("restore changed the held charge: %v", err)
	}
	if _, err := f.s.ReleaseGuardedOriginalStockRunner(ctx, f.auth, handle, observeProof(), "wrong-group"); !errors.Is(err, admission.ErrStockRelease) {
		t.Fatalf("wrong group accepted an otherwise exact proof: %v", err)
	}
	released, err := f.s.ReleaseGuardedOriginalStockRunner(ctx, f.auth, handle, observeProof())
	if err != nil {
		t.Fatalf("ReleaseGuardedOriginalStockRunner failed: %v", err)
	}
	if released.RequestKey != f.plan.Request.Key || released.Release.Request.Resources.Runners != 1 {
		t.Fatalf("unexpected release result: %+v", released)
	}
	snap, err := f.s.Snapshot(ctx)
	if err != nil || snap.Allocated.Global.Runners != 0 {
		t.Fatalf("expected 0 allocated runners after release, got %+v (err=%v)", snap.Allocated.Global, err)
	}

	// 4. Duplicate proof or second ReleaseGuardedRetired call is refused and never double-credits.
	if _, err := f.s.ReleaseGuardedOriginalStockRunner(ctx, f.auth, handle, observeProof()); !errors.Is(err, admission.ErrStockAlreadyReleased) {
		t.Fatalf("expected ErrStockAlreadyReleased on replayed proof, got %v", err)
	}
	owner.mu.Lock()
	owner.proofNotFound = true
	owner.mu.Unlock()
	if _, err := f.c.ReleaseGuardedRetired(ctx, f.auth, handle); !errors.Is(err, admission.ErrStockAlreadyReleased) {
		t.Fatalf("repeat release with unavailable owner proof did not converge from the committed release: %v", err)
	}
	if _, err := f.c.ReleaseGuardedRetired(ctx, f.auth, handle, "wrong-group"); !errors.Is(err, admission.ErrStockRelease) {
		t.Fatalf("repeat release accepted a mismatched group: %v", err)
	}

	// 5. LookupGuardedOriginalStockRelease converges across restart.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := admission.OpenSQLite(f.path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	tombstone, found, err := reopened.LookupGuardedOriginalStockRelease(ctx, f.auth, handle)
	if err != nil || !found || tombstone.Release.AbsenceDigest != released.Release.AbsenceDigest {
		t.Fatalf("expected durable one-time release tombstone across restart, got found=%v tombstone=%+v err=%v", found, tombstone, err)
	}
}
