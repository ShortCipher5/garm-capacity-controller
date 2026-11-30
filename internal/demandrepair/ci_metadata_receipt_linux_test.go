package demandrepair

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func ciReceiptFixture(now time.Time, job, check int64, nonce string) (ciVerifiedOIDC, ciJobMetadataReceipt) {
	commit := strings.Repeat("1", 40)
	caller := ciWorkflowReceiptFile{101, ciWorkflowLocator{"Org/Repo", ".github/workflows/build.yml", commit}, sha256.Sum256([]byte("units"))}
	jwt := ciVerifiedOIDC{replayKey: sha256.Sum256([]byte("test issuer NUL " + nonce)), expires: now.Add(5 * time.Minute),
		claims: ciAuthenticatedWorkflowClaims{repositoryID: 101, runID: 201, attempt: 1, checkRunID: check,
			workflowRef: "Org/Repo/.github/workflows/build.yml@refs/heads/main", workflowSHA: commit}}
	receipt := ciJobMetadataReceipt{Job: cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: strings.Repeat("3", 64), RepositoryID: 101,
		WorkflowID: 21, RunID: 201, Attempt: 1}, JobID: job}, CheckRunID: check, Caller: caller}
	return jwt, receipt
}

// Storage-only fixture. Live callers use acceptResolved, which owns the real guard.
func (s *ciMetadataReceiptStore) testCommit(ctx context.Context, now time.Time, v ciVerifiedOIDC, r ciJobMetadataReceipt) (bool, error) {
	return s.commit(ctx, now, v, r, func() (func(), error) { return func() {}, nil })
}

func ciReceiptTestPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(p, "metadata.sqlite")
}

func TestCIMetadataReceiptRestartRetireAndConflict(t *testing.T) {
	ctx := context.Background()
	path := ciReceiptTestPath(t)
	now := time.Unix(1_800_000_000, 0)
	jwt, record := ciReceiptFixture(now, 301, 401, "one")
	store, err := initializeCIMetadataReceiptStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	lineage := store.lineage
	if added, err := store.testCommit(ctx, now, jwt, record); !added || err != nil {
		t.Fatalf("first commit %t %v", added, err)
	}
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openCIMetadataReceiptStore(ctx, path, strings.Repeat("e", 64)); err != ErrObservation {
		t.Fatal("accepted wrong lineage", err)
	}
	if _, err := initializeCIMetadataReceiptStore(ctx, path); err != ErrObservation {
		t.Fatal("adopted existing ledger", err)
	}
	store, err = openCIMetadataReceiptStore(ctx, path, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()
	if added, err := store.testCommit(ctx, now.Add(time.Second), jwt, record); added || err != nil {
		t.Fatalf("retry %t %v", added, err)
	}
	if got, err := store.lookup(ctx, now.Add(2*time.Second), record.Job); err != nil || got.Caller.Digest != record.Caller.Digest ||
		got.Caller.Locator.repository != "org/repo" || got.CheckRunID != record.CheckRunID {
		t.Fatalf("read after restart %+v %v", got, err)
	}
	if _, err := store.testCommit(ctx, now, jwt, record); err != ErrObservation {
		t.Fatal("clock rollback accepted", err)
	}
	expect := func(v ciVerifiedOIDC, r ciJobMetadataReceipt) {
		t.Helper()
		if added, err := store.testCommit(ctx, now.Add(3*time.Second), v, r); added || err != ErrObservation {
			t.Fatalf("accepted competing receipt: %t %v", added, err)
		}
	}
	other, another := ciReceiptFixture(now, 302, 402, "one")
	expect(other, another) // same replay, different job
	changed := record
	changed.Caller.Digest = sha256.Sum256([]byte("other source"))
	expect(jwt, changed)
	changed = record
	changed.Job.Attempt.Source = strings.Repeat("5", 64)
	expect(jwt, changed)
	changed = record
	changed.Job.Attempt.WorkflowID++
	expect(jwt, changed)
	competitor, _ := ciReceiptFixture(now, 301, 401, "two")
	expect(competitor, record)
	renumbered, r := ciReceiptFixture(now, 303, 401, "three")
	expect(renumbered, r)
	invalid := record
	invalid.Caller.Locator.path = ".github/workflows/different.yml"
	expect(jwt, invalid)
	if err := store.prune(ctx, now.Add(ciMetadataRetention)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.lookup(ctx, now.Add(ciMetadataRetention), record.Job); err != ErrObservation {
		t.Fatal("retired payload still available", err)
	}
	var guards, payloads, replays int
	for q, out := range map[string]*int{"SELECT count(*) FROM jobs": &guards, "SELECT count(*) FROM metadata": &payloads, "SELECT count(*) FROM replays": &replays} {
		if e := store.db.QueryRow(q).Scan(out); e != nil {
			t.Fatal(e)
		}
	}
	if guards != 1 || payloads != 0 || replays != 0 {
		t.Fatalf("bad retention state %d %d %d", guards, payloads, replays)
	}
	late := now.Add(ciMetadataRetention + time.Minute)
	future, _ := ciReceiptFixture(late, 301, 401, "one")
	if added, err := store.testCommit(ctx, late, future, changed); added || err != ErrObservation {
		t.Fatal("accepted relabel after prune", added, err)
	}
}

func TestCIMetadataReceiptAtomicAcrossConnections(t *testing.T) {
	ctx := context.Background()
	path := ciReceiptTestPath(t)
	now := time.Unix(1_800_000_000, 0)
	a, err := initializeCIMetadataReceiptStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	b, err := openCIMetadataReceiptStore(ctx, path, a.lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	if _, err := a.db.Exec("CREATE TRIGGER abort_test BEFORE INSERT ON replays BEGIN SELECT RAISE(ABORT,'test failure'); END"); err != nil {
		t.Fatal(err)
	}
	jwt, record := ciReceiptFixture(now, 301, 401, "one")
	if inserted, err := a.testCommit(ctx, now, jwt, record); inserted || err != ErrObservation {
		t.Fatal("injected failure did not refuse")
	}
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM jobs").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial job was committed", count, err)
	}
	if err := a.db.QueryRow("SELECT count(*) FROM metadata").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial payload was committed", count, err)
	}
	if _, err := a.db.Exec("DROP TRIGGER abort_test"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan [2]bool, 2)
	for i, s := range []*ciMetadataReceiptStore{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			v, r := ciReceiptFixture(now, 301, 401, []string{"one", "two"}[i])
			added, e := s.testCommit(ctx, now, v, r)
			results <- [2]bool{added, e == ErrObservation}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	accepted, refused := 0, 0
	for v := range results {
		if v[0] {
			accepted++
		}
		if v[1] {
			refused++
		}
	}
	if accepted != 1 || refused != 1 {
		t.Fatalf("single winner, got accepted=%d refused=%d", accepted, refused)
	}
}

func TestCIMetadataReceiptRejectsUnsafeFilesAndRows(t *testing.T) {
	ctx := context.Background()
	path := ciReceiptTestPath(t)
	lineage := strings.Repeat("d", 64)
	if _, err := openCIMetadataReceiptStore(ctx, path, lineage); err != ErrObservation {
		t.Fatal("open created missing ledger")
	}
	if err := os.Symlink("/dev/null", path+"-journal"); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeCIMetadataReceiptStore(ctx, path); err != ErrObservation {
		t.Fatal("accepted sidecar")
	}
	if err := os.Remove(path + "-journal"); err != nil {
		t.Fatal(err)
	}
	store, err := initializeCIMetadataReceiptStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	jwt, receipt := ciReceiptFixture(now, 301, 401, "one")
	// Independently pinned reusable file is optional, but partial/mismatched claims never pass.
	called := ciWorkflowReceiptFile{501, ciWorkflowLocator{"Org/Reusable", ".github/workflows/test.yml", strings.Repeat("2", 40)}, sha256.Sum256([]byte("called"))}
	jwt.claims.jobWorkflowRef = "Org/Reusable/.github/workflows/test.yml@refs/heads/main"
	if _, err := store.testCommit(ctx, now, jwt, receipt); err != ErrObservation {
		t.Fatal("accepted partial reusable claim")
	}
	jwt.claims.jobWorkflowSHA = called.Locator.commit
	receipt.Reusable = &called
	if ok, err := store.testCommit(ctx, now, jwt, receipt); !ok || err != nil {
		t.Fatal("valid reusable receipt refused", err)
	}
	if got, err := store.lookup(ctx, now, receipt.Job); err != nil || got.Reusable == nil || got.Reusable.Digest != called.Digest {
		t.Fatal("cannot read reusable receipt", err)
	}
	// A corrupted payload cannot masquerade as a receipt after read or exact retry.
	if _, err := store.db.Exec("DROP TRIGGER immutable_metadata_update; UPDATE metadata SET payload=X'7b7d'"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.lookup(ctx, now, receipt.Job); err != ErrObservation {
		t.Fatal("corrupted payload read")
	}
	if _, err := store.testCommit(ctx, now, jwt, receipt); err != ErrObservation {
		t.Fatal("corrupted payload replay acknowledged")
	}
	lineage = store.lineage
	if err := store.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := openCIMetadataReceiptStore(ctx, path, lineage); err != ErrObservation {
		t.Fatal("hardlinked ledger accepted")
	}
	if err := os.Remove(path + ".link"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := openCIMetadataReceiptStore(ctx, path, lineage); err != ErrObservation {
		t.Fatal("world-readable ledger accepted")
	}
	if err := os.Symlink(path, path+".symlink"); err != nil {
		t.Fatal(err)
	}
	if _, err := openCIMetadataReceiptStore(ctx, path+".symlink", lineage); err != ErrObservation {
		t.Fatal("symlink accepted")
	}
}
