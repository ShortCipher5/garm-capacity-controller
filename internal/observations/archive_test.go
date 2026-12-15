package observations

import (
	"errors"
	"os"
	"testing"
	"time"
)

func archiveFixture(t *testing.T, max int) (string, *Archive) {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Init(d, "site", 7, max); err != nil {
		t.Fatal(err)
	}
	a, err := Open(d, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	return d, a
}

func evidence(id, kind string, at time.Time) Event {
	return Event{EventID: id, Kind: kind, Source: "fixture", Synthetic: true, Confidence: "provider", Repository: "repo", JobID: "job", Group: "group", Server: "host", OccurredAt: at, ObservedAt: at}
}

func TestArchiveOutOfOrderRestartAndConflict(t *testing.T) {
	d, a := archiveFixture(t, 10)
	ctx := t.Context()
	at := time.Now().UTC().Add(-time.Hour)
	events := []Event{evidence("end", "completed", at.Add(time.Minute)), evidence("begin", "queued", at)}
	if n, err := a.Import(ctx, events); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d, "other-site", false); err == nil {
		t.Fatal("lineage mismatch accepted")
	}
	if err := Init(d, "site", 7, 20); err == nil {
		t.Fatal("archive overwritten")
	}
	a, err := Open(d, "site", true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if n, err := a.Import(ctx, events); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	changed := events[1]
	changed.JobID = "different"
	if _, err := a.Import(ctx, []Event{evidence("other", "queued", at), changed}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	reader, err := Open(d, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := reader.Import(ctx, events); err == nil {
		t.Fatal("read handle mutated archive")
	}
	page, err := reader.Query(ctx, Filter{Group: "group", Repository: "repo", JobID: "job", Limit: 1})
	if err != nil || len(page.Events) != 1 || page.Events[0].Kind != "queued" || page.NextBefore != 2 {
		t.Fatal(page, err)
	}
	if _, err := a.Import(ctx, []Event{evidence("third", "started", at)}); err != nil {
		t.Fatal(err)
	}
	page, err = reader.Query(ctx, Filter{Before: page.NextBefore})
	if err != nil || len(page.Events) != 1 || page.Events[0].Kind != "completed" || page.NextBefore != 0 {
		t.Fatal(page, err)
	}
}

func TestArchiveBoundsAndDecisionEvidence(t *testing.T) {
	_, a := archiveFixture(t, 2)
	at := time.Now().UTC().Add(-time.Hour)
	e := evidence("decision", "decision", at)
	eligible := true
	rank := int64(1)
	zero := int64(0)
	e.Decision = &Decision{PolicyRevision: "revision", Candidates: []Candidate{{Server: "small", Pool: "pool", Reasons: []string{"disk"}}, {Server: "large", Pool: "pool", Selected: true, Eligible: &eligible, Rank: &rank, Reserved: &Resources{CPU: &zero}}}}
	sample := evidence("usage", "sample", at.Add(time.Minute))
	sample.Sample = &Sample{CPUMillis: &zero}
	if _, err := a.Import(t.Context(), []Event{e, sample, evidence("late", "queued", at.Add(-time.Hour))}); err != nil {
		t.Fatal(err)
	}
	page, err := a.Query(t.Context(), Filter{})
	if err != nil || len(page.Events) != 2 || page.Removed != 1 || page.Events[1].Decision.Candidates[0].Eligible != nil || page.Events[0].Sample.MemoryBytes != nil || *page.Events[0].Sample.CPUMillis != 0 {
		t.Fatal(page, err)
	}
	eligible = false
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	stale := evidence("stale", "queued", at.AddDate(0, 0, -8))
	if _, err := a.Import(t.Context(), []Event{stale}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	invalid := evidence("bad", "cleanup_verified", at)
	if _, err := a.Import(t.Context(), []Event{invalid}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := a.db.Exec("UPDATE settings SET version=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Query(t.Context(), Filter{}); !errors.Is(err, ErrArchive) {
		t.Fatal("unexpected version", err)
	}
}

func TestArchiveBackupCoverageAndCompatibility(t *testing.T) {
	d, a := archiveFixture(t, 20)
	at := time.Now().UTC().Add(-time.Hour)
	sample := evidence("sample", "sample", at)
	measured := int64(25)
	sample.Sample = &Sample{CPUMillis: &measured}
	other := evidence("other", "queued", at)
	other.JobID = "different"
	if _, err := a.Import(t.Context(), []Event{sample, evidence("done", "completed", at), other}); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := os.Chmod(dst, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Backup(t.Context(), d, "site", dst); err != nil {
		t.Fatal(err)
	}
	if err := Backup(t.Context(), d, "site", dst); err == nil {
		t.Fatal("copy overwritten")
	}
	if err := Verify(t.Context(), dst, "other-site"); err == nil {
		t.Fatal("lineage mismatch accepted")
	}
	copy, err := Open(dst, "site", false)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	p, err := copy.Query(t.Context(), Filter{Coverage: true, Limit: 1})
	if err != nil || len(p.Events) != 1 || len(p.Coverage) != 1 || p.Coverage[0] != (Coverage{Synthetic: true, Jobs: 2, Sampled: 1, Completed: 1}) {
		t.Fatal(p, err)
	}
}

func TestArchiveStorageScopeAndExpiry(t *testing.T) {
	_, a := archiveFixture(t, 10)
	now := time.Now().UTC()
	e := evidence("storage", "sample", now.Add(-time.Hour))
	total, available := int64(1000), int64(500)
	e.Sample = &Sample{StorageTotalInodes: &total, StorageAvailableInodes: &available}
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrInvalid) {
		t.Fatal("host counters attributed to job", err)
	}
	e.JobID = ""
	available = 1001
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrInvalid) {
		t.Fatal("impossible available count", err)
	}
	available = 0
	if _, err := a.Import(t.Context(), []Event{e}); err != nil {
		t.Fatal(err)
	}
	// Move only the occurrence index behind the cutoff to model offline time.
	if _, err := a.db.Exec("UPDATE events SET occurred=?", now.AddDate(0, 0, -8).UnixNano()); err != nil {
		t.Fatal(err)
	}
	p, err := a.Query(t.Context(), Filter{})
	if err != nil || len(p.Events) != 0 || p.Removed != 0 {
		t.Fatal(p, err)
	}
	if _, err := a.Import(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	p, err = a.Query(t.Context(), Filter{})
	if err != nil || len(p.Events) != 0 || p.Removed != 1 {
		t.Fatal(p, err)
	}
}

func TestArchiveRefusedRouteRequiresReasonAndEarlierSnapshot(t *testing.T) {
	_, a := archiveFixture(t, 10)
	at := time.Now().UTC().Add(-time.Hour)
	e := evidence("noroute", "decision", at)
	e.Decision = &Decision{PolicyRevision: "2", Candidates: []Candidate{}}
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unexplained decision accepted")
	}
	e.Decision.Refusal = "No matching stock route"
	future := at.Add(time.Minute)
	e.Decision.SnapshotAt = &future
	if _, err := a.Import(t.Context(), []Event{e}); !errors.Is(err, ErrInvalid) {
		t.Fatal("later snapshot accepted")
	}
	e.Decision.SnapshotAt = &at
	if n, err := a.Import(t.Context(), []Event{e}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}
