package cihealthreport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func fixturePublication(t *testing.T, attempt cihealth.AttemptKey, artifacts ...fixtureArtifact) Publication {
	t.Helper()
	manifest, archives := fixtureManifest(t, attempt, artifacts...)
	ingested, err := IngestReports(t.Context(), IngestInput{Scope: fixtureScope{attempt: true}, Manifest: manifest, Archives: archives})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := NewPublication(ingested)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestStoreSaveLoadIsIdempotentAndDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "publications.json")
	store, err := OpenPublicationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	saved, err := store.SavePublication(t.Context(), pub)
	if err != nil || !saved.Created {
		t.Fatalf("first save must create the record: %+v %v", saved, err)
	}
	again, err := store.SavePublication(t.Context(), pub)
	if err != nil || again.Created || again.Record.ReceivedAt != saved.Record.ReceivedAt {
		t.Fatalf("identical save must return the existing record: %+v %v", again, err)
	}
	loaded, found, err := store.LoadPublication(t.Context(), fixtureAttemptKey)
	if err != nil || !found || loaded.ReceivedAt != saved.Record.ReceivedAt || len(loaded.Reports) != 1 {
		t.Fatalf("load did not return the retained record: %+v %v", loaded, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenPublicationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, found, err = reopened.LoadPublication(t.Context(), fixtureAttemptKey)
	if err != nil || !found || len(loaded.Reports) != 1 || loaded.Scope != pub.Scope {
		t.Fatalf("durable reload lost the publication: %+v %v", loaded, err)
	}
}

func TestStoreRejectsConflictingClaimForSameAttempt(t *testing.T) {
	store, err := OpenPublicationStore(filepath.Join(t.TempDir(), "publications.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), pub); err != nil {
		t.Fatal(err)
	}
	conflict := pub
	conflict.Reports[0].Totals.Passed++
	if _, err := store.SavePublication(t.Context(), conflict); !errors.Is(err, ErrReportStore) {
		t.Fatalf("conflicting claim must refuse: %v", err)
	}
}

func TestStoreRefusesInvalidShardOwnershipOnSaveAndReopen(t *testing.T) {
	for name, shard := range map[string]string{"missing shard": "", "duplicate slot": "unit"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reports.json")
			store, err := OpenPublicationStore(path)
			if err != nil {
				t.Fatal(err)
			}
			pub := fixturePublication(t, fixtureAttemptKey,
				fixtureArtifact{id: 500, job: 9001, shard: "unit"},
				fixtureArtifact{id: 501, job: 9002, shard: "integration"})
			pub.Reports[1].Shard = shard
			if _, err := store.SavePublication(t.Context(), pub); !errors.Is(err, ErrReportStore) {
				t.Fatalf("ambiguous publication accepted: %v", err)
			}
			if _, found, err := store.LoadPublication(t.Context(), pub.Attempt); err != nil || found {
				t.Fatalf("failed save left a record: found=%v err=%v", found, err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			stored := StoredPublication{Scope: pub.Scope, Attempt: pub.Attempt, ReceivedAt: time.Now().UTC(), Reports: pub.Reports}
			wire, err := json.Marshal(publicationStoreState{Format: publicationStoreFormat, Publications: []StoredPublication{stored}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, wire, 0600); err != nil {
				t.Fatal(err)
			}
			if reopened, err := OpenPublicationStore(path); reopened != nil || !errors.Is(err, ErrReportStore) {
				t.Fatalf("ambiguous persisted report reopened: %v", err)
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != string(wire) {
				t.Fatalf("refused snapshot should be untouched: %v", err)
			}
		})
	}
}

func TestReportSnapshotRequiresExplicitFrameworkRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports.json")
	store, err := OpenPublicationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), pub); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const exact = `"Retry":0,`
	if strings.Count(string(wire), exact) != 1 {
		t.Fatal("expected one explicit capitalized Retry field in persisted format")
	}
	for name, replacement := range map[string]string{
		"lone lowercase": `"retry":0,`, "lone mixed case": `"ReTry":0,`,
		"omitted": "", "null": `"Retry":null,`, "duplicate": `"Retry":0,"Retry":1,`,
		"folded duplicate": `"Retry":0,"retry":0,`, "wrong type": `"Retry":"0",`,
		"overflow": `"Retry":65536,`, "unknown field": `"Foreign":false,"Retry":0,`,
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(string(wire), exact, replacement, 1)
			if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := OpenPublicationStore(path); got != nil || !errors.Is(err, ErrReportStore) {
				t.Fatalf("unexpected reopened snapshot or error: store=%v err=%v", got, err)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != bad {
				t.Fatalf("refused snapshot changed: %v", err)
			}
		})
	}
	for _, retry := range []uint16{0, 1, 65535} {
		valid := strings.Replace(string(wire), exact, fmt.Sprintf(`"Retry":%d,`, retry), 1)
		if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
			t.Fatal(err)
		}
		reopened, err := OpenPublicationStore(path)
		if err != nil {
			t.Fatal(err)
		}
		got, found, err := reopened.LoadPublication(t.Context(), fixtureAttemptKey)
		if err != nil || !found || len(got.Reports) != 1 || got.Reports[0].Retry != retry {
			t.Fatalf("explicit retry %d not retained: found=%v err=%v", retry, found, err)
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStoreRejectsCrossAttemptReuse(t *testing.T) {
	store, err := OpenPublicationStore(filepath.Join(t.TempDir(), "publications.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	attemptOne := fixtureAttempt("fixture_source", 10, 11, 12, 1)
	attemptTwo := fixtureAttempt("fixture_source", 10, 11, 12, 2)
	first := fixturePublication(t, attemptOne, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	reused := fixturePublication(t, attemptTwo, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), reused); !errors.Is(err, ErrReportStore) {
		t.Fatalf("cross-attempt reuse of proved report bytes must refuse: %v", err)
	}
	reusedMetadata := fixturePublication(t, attemptTwo, fixtureArtifact{id: 500})
	if _, err := store.SavePublication(t.Context(), reusedMetadata); !errors.Is(err, ErrReportStore) {
		t.Fatalf("cross-attempt reuse of a run-only artifact must refuse: %v", err)
	}
	independent := fixturePublication(t, attemptTwo, fixtureArtifact{id: 501, job: 9002, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), independent); err != nil {
		t.Fatalf("independent attempt evidence must save: %v", err)
	}
}

func TestStorePurgesBySharedRetentionWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "publications.json")
	clock := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	store, err := openPublicationStore(path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	old := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(cihealth.HistoryRetentionWindow + time.Hour)
	fresh := fixturePublication(t, fixtureAttempt("fixture_source", 10, 11, 12, 2), fixtureArtifact{id: 501, job: 9002, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.LoadPublication(t.Context(), fixtureAttemptKey); err != nil || found {
		t.Fatalf("expired publication must be purged: found=%v err=%v", found, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	clock = clock.Add(time.Hour)
	reopened, err := openPublicationStore(path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, found, err := reopened.LoadPublication(t.Context(), fresh.Attempt); err != nil || !found {
		t.Fatalf("in-window publication must survive reopen: found=%v err=%v", found, err)
	}
}

func TestStoreRefusesForeignCorruptOrUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte(`{"format":"other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPublicationStore(corrupt); !errors.Is(err, ErrReportStore) {
		t.Fatalf("foreign file must refuse: %v", err)
	}
	garbled := filepath.Join(dir, "garbled.json")
	if err := os.WriteFile(garbled, []byte("not json at all"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPublicationStore(garbled); !errors.Is(err, ErrReportStore) {
		t.Fatalf("garbled file must refuse: %v", err)
	}
	worldReadable := filepath.Join(dir, "readable.json")
	if err := os.WriteFile(worldReadable, []byte(`{"format":"garm-test-report-publications-v1","publications":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldReadable, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPublicationStore(worldReadable); !errors.Is(err, ErrReportStore) {
		t.Fatalf("non-private file must refuse: %v", err)
	}
	if _, err := OpenPublicationStore(dir); !errors.Is(err, ErrReportStore) {
		t.Fatalf("directory must refuse: %v", err)
	}
}

func TestReadPublicationSnapshotStopsAtBoundPlusOne(t *testing.T) {
	for _, size := range []int{publicationStoreMaxBytes, publicationStoreMaxBytes + 16} {
		reader := strings.NewReader(strings.Repeat(" ", size))
		raw, err := readBoundedPublicationSnapshot(reader)
		if size == publicationStoreMaxBytes {
			if err != nil || len(raw) != size || reader.Len() != 0 {
				t.Fatalf("snapshot at byte ceiling refused: length=%d unread=%d err=%v", len(raw), reader.Len(), err)
			}
		} else if !errors.Is(err, ErrReportStore) || raw != nil || reader.Len() != 15 {
			t.Fatalf("overrun read past the sentinel byte or returned data: length=%d unread=%d err=%v", len(raw), reader.Len(), err)
		}
	}
}

func TestStoreRefusesOversizedSnapshotWithoutChangingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "publications.json")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, publicationStoreMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenPublicationStore(path); store != nil || !errors.Is(err, ErrReportStore) {
		t.Fatalf("oversized snapshot opened: store=%v err=%v", store, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != publicationStoreMaxBytes+1 {
		t.Fatalf("oversized snapshot changed: info=%v err=%v", info, err)
	}
}

func TestStoreRejectsInvalidPublicationsAndClosedUse(t *testing.T) {
	store, err := OpenPublicationStore(filepath.Join(t.TempDir(), "publications.json"))
	if err != nil {
		t.Fatal(err)
	}
	pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	badScope := pub
	badScope.Scope = cihealth.HistoryScope{Source: "fixture_source", RepositoryID: 10, WorkflowID: 12}
	if _, err := store.SavePublication(t.Context(), badScope); !errors.Is(err, ErrReportStore) {
		t.Fatalf("scope/attempt mismatch must refuse: %v", err)
	}
	badRow := pub
	badRow.Reports[0].EntrySHA256 = [32]byte{}
	if _, err := store.SavePublication(t.Context(), badRow); !errors.Is(err, ErrReportStore) {
		t.Fatalf("unpinned report must refuse: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SavePublication(t.Context(), pub); !errors.Is(err, ErrReportStore) {
		t.Fatalf("closed store save must refuse: %v", err)
	}
	if _, _, err := store.LoadPublication(t.Context(), fixtureAttemptKey); !errors.Is(err, ErrReportStore) {
		t.Fatalf("closed store load must refuse: %v", err)
	}
}

func TestStoreBoundsRetainedScopes(t *testing.T) {
	store, err := OpenPublicationStore(filepath.Join(t.TempDir(), "publications.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < publicationStoreMaxScopes; i++ {
		attempt := fixtureAttempt("fixture_source", int64(100+i), 11, 12, 1)
		pub := fixturePublication(t, attempt, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
		if _, err := store.SavePublication(t.Context(), pub); err != nil {
			t.Fatalf("scope %d must save: %v", i, err)
		}
	}
	overflow := fixturePublication(t, fixtureAttempt("fixture_source", 9999, 11, 12, 1), fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	if _, err := store.SavePublication(t.Context(), overflow); !errors.Is(err, ErrReportStore) {
		t.Fatalf("scope ceiling must refuse: %v", err)
	}
}

func TestStoreEnforcesRetentionAtReadTimeOnIdleStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "publications.json")
	clock := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	store, err := openPublicationStore(path, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit"})
	saved, err := store.SavePublication(t.Context(), pub)
	if err != nil {
		t.Fatal(err)
	}
	// One second before the cutoff the record is still readable.
	clock = saved.Record.ReceivedAt.Add(cihealth.HistoryRetentionWindow - time.Second)
	if _, found, err := store.LoadPublication(t.Context(), fixtureAttemptKey); err != nil || !found {
		t.Fatalf("in-window record must stay readable on an idle store: found=%v err=%v", found, err)
	}
	// Exactly at the cutoff it is excluded, with no save or restart in between.
	clock = saved.Record.ReceivedAt.Add(cihealth.HistoryRetentionWindow)
	if _, found, err := store.LoadPublication(t.Context(), fixtureAttemptKey); err != nil || found {
		t.Fatalf("record at the cutoff must be excluded at read time: found=%v err=%v", found, err)
	}
	// Scoped bulk reads enforce the same cutoff.
	scope := cihealth.HistoryScope{Source: "fixture_source", RepositoryID: 10, WorkflowID: 11}
	pubs, _, err := store.LoadScopePublications(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubs) != 0 {
		t.Fatalf("expired record leaked through scoped read: %+v", pubs)
	}
	clock = saved.Record.ReceivedAt.Add(cihealth.HistoryRetentionWindow - time.Second)
	pubs, _, err = store.LoadScopePublications(t.Context(), scope)
	if err != nil || len(pubs) != 1 {
		t.Fatalf("in-window scoped read must return the record: %+v %v", pubs, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadScopePublications(t.Context(), scope); err == nil {
		t.Fatal("closed store scoped read must refuse")
	}
}

func TestReportStoreSaveResultDoesNotAliasRetainedRecord(t *testing.T) {
	store, err := OpenPublicationStore(filepath.Join(t.TempDir(), "publications.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pub := fixturePublication(t, fixtureAttemptKey,
		fixtureArtifact{id: 500, job: 9001, shard: "unit",
			xml:   []byte(`<testsuite><testcase name="a" time="1"/></testsuite>`),
			cases: []ReportManifestCase{{Occurrence: 1, CaseID: 41}}},
		fixtureArtifact{id: 501},
	)
	saved, err := store.SavePublication(t.Context(), pub)
	if err != nil || !saved.Created {
		t.Fatalf("valid publication not saved: %v", err)
	}
	saved.Record.Reports[0].ArtifactID = 888
	saved.Record.Reports[0].Cases[0].CaseID = 999
	saved.Record.Metadata[0].ArtifactID = 777
	loaded, found, err := store.LoadPublication(t.Context(), pub.Attempt)
	if err != nil || !found || loaded.Reports[0].ArtifactID != 500 ||
		loaded.Reports[0].Cases[0].CaseID != 41 || loaded.Metadata[0].ArtifactID != 501 {
		t.Fatalf("mutating the save result changed the retained record: %+v, %v", loaded, err)
	}
	if again, err := store.SavePublication(t.Context(), pub); err != nil || again.Created {
		t.Fatalf("mutating the save result changed idempotent replay: %+v, %v", again, err)
	}
}

func TestReportStoreRefusesInvalidSummaryAtSaveReopenAndRender(t *testing.T) {
	for name, alter := range map[string]func(*StoredReport){
		"negative outcome":           func(r *StoredReport) { r.Totals.Passed = -1 },
		"too many outcomes":          func(r *StoredReport) { r.Totals.Failed++ },
		"timed without case":         func(r *StoredReport) { r.Timed = r.Totals.Cases + 1 },
		"impossible mean":            func(r *StoredReport) { r.Mean++ },
		"impossible percentile":      func(r *StoredReport) { r.P95-- },
		"negative duration":          func(r *StoredReport) { r.TotalTimedDuration = -1 },
		"contradictory known case":   func(r *StoredReport) { r.Cases[0].Outcome = Failure },
		"contradictory known timing": func(r *StoredReport) { r.Cases[0].Duration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snapshot.json")
			store, err := OpenPublicationStore(path)
			if err != nil {
				t.Fatal(err)
			}
			pub := fixturePublication(t, fixtureAttemptKey, fixtureArtifact{id: 500, job: 9001, shard: "unit",
				xml:   []byte(`<testsuite><testcase name="a" time="1"/></testsuite>`),
				cases: []ReportManifestCase{{Occurrence: 1, CaseID: 41}}})
			alter(&pub.Reports[0])
			if got, err := store.SavePublication(t.Context(), pub); got.Created || !errors.Is(err, ErrReportStore) {
				t.Fatalf("invalid summary became durable: %+v %v", got, err)
			}
			_ = store.Close()
			retained := StoredPublication{Scope: pub.Scope, Attempt: pub.Attempt, ReceivedAt: time.Now().UTC(), Reports: pub.Reports}
			if v, err := RenderPublication(retained, nil); v.JobLevelEvidence || !errors.Is(err, ErrReportView) {
				t.Fatalf("invalid summary reached display: %+v %v", v, err)
			}
			raw, err := json.Marshal(publicationStoreState{publicationStoreFormat, []StoredPublication{retained}})
			if err != nil || os.WriteFile(path, raw, 0600) != nil {
				t.Fatal("could not stage a private malformed snapshot")
			}
			if reopened, err := OpenPublicationStore(path); reopened != nil || !errors.Is(err, ErrReportStore) {
				t.Fatalf("invalid summary passed reopen: %v, %v", reopened, err)
			}
		})
	}
}

func TestReportStoreReopenRequiresCrossAttemptArtifactIsolation(t *testing.T) {
	first := storedFixturePublication(t)
	second := storedFixturePublication(t)
	second.Attempt.Attempt++
	second.Reports = nil
	second.Metadata = []StoredMetadata{{ArtifactID: first.Reports[0].ArtifactID, ArchiveSHA256: fixtureArchiveSHA}}
	write := func(pubs ...StoredPublication) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "snapshot.json")
		raw, err := json.Marshal(publicationStoreState{publicationStoreFormat, pubs})
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("could not stage a private snapshot")
		}
		return path
	}
	for _, pubs := range [][]StoredPublication{{first, second}, {second, first}} {
		if reopened, err := OpenPublicationStore(write(pubs...)); reopened != nil || !errors.Is(err, ErrReportStore) {
			t.Fatalf("cross-attempt artifact was accepted after reopen: %v, %v", reopened, err)
		}
	}
	second.Scope.RepositoryID++
	second.Attempt.RepositoryID++
	if reopened, err := OpenPublicationStore(write(first, second)); err != nil {
		t.Fatalf("identical numeric ID in an independently scoped repository was refused: %v", err)
	} else {
		reopened.Close()
	}
}
