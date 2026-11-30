package cihealthreport

import (
	"crypto/sha256"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestPreflightBindsOriginalShardsBeforeReadingArchive(t *testing.T) {
	job := cihealth.JobKey{Attempt: fixtureAttemptKey, JobID: 9001}
	otherJob := cihealth.JobKey{Attempt: fixtureAttemptKey, JobID: 9002}
	xml := []byte(`<testsuite><testcase name="one"/></testsuite>`)
	// Simulate a separately reviewed producer's upstream assertions. These
	// literals are not derived by converting the manifest under test.
	shared := sha256.Sum256([]byte("original archive fixture bytes"))
	entry := sha256.Sum256(xml)
	m := ReportManifest{Source: "fixture_source", RepositoryID: 10, WorkflowID: 11, RunID: 12, Attempt: 1,
		Artifacts: []ReportManifestArtifact{
			{ArtifactID: 504, ArchiveBytes: 100, ArchiveSHA256: shared},
			{ArtifactID: 501, ArchiveBytes: 120, ArchiveSHA256: shared, Job: &ReportManifestJob{JobID: 9001, Shard: "integration", Retry: 0},
				EntryName: "reports/two.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry},
			{ArtifactID: 500, ArchiveBytes: 120, ArchiveSHA256: shared, Job: &ReportManifestJob{JobID: 9001, Shard: "unit", Retry: 0},
				EntryName: "reports/one.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry, Cases: []ReportManifestCase{{Occurrence: 1, CaseID: 88}}},
			{ArtifactID: 502, ArchiveBytes: 120, ArchiveSHA256: shared, Job: &ReportManifestJob{JobID: 9002, Shard: "unit", Retry: 1},
				EntryName: "reports/one.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry},
		},
	}
	claims := []ReviewedReportProducerClaim{
		{Job: job, CheckRunID: 7001, ArtifactID: 500, Shard: "unit", Retry: 0, ArchiveBytes: 120, ArchiveSHA256: shared,
			EntryName: "reports/one.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry, Cases: []ReportManifestCase{{Occurrence: 1, CaseID: 88}}},
		{Job: otherJob, CheckRunID: 7002, ArtifactID: 502, Shard: "unit", Retry: 1, ArchiveBytes: 120, ArchiveSHA256: shared,
			EntryName: "reports/one.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry},
		{Job: job, CheckRunID: 7001, ArtifactID: 501, Shard: "integration", Retry: 0, ArchiveBytes: 120, ArchiveSHA256: shared,
			EntryName: "reports/two.xml", EntryBytes: int64(len(xml)), EntrySHA256: entry},
	}
	jobs := []ObservedReportProducerJob{{Job: otherJob, CheckRunID: 7002}, {Job: job, CheckRunID: 7001}}
	if err := PreflightReviewedReportProducers(m, claims, jobs); err != nil {
		t.Fatalf("explicit shard/retry claims failed: %v", err)
	}
	for name, change := range map[string]func(*ReviewedReportProducerClaim){
		"repository":       func(c *ReviewedReportProducerClaim) { c.Job.Attempt.RepositoryID++ },
		"source":           func(c *ReviewedReportProducerClaim) { c.Job.Attempt.Source = "other_source" },
		"workflow":         func(c *ReviewedReportProducerClaim) { c.Job.Attempt.WorkflowID++ },
		"attempt":          func(c *ReviewedReportProducerClaim) { c.Job.Attempt.Attempt++ },
		"job":              func(c *ReviewedReportProducerClaim) { c.Job, c.CheckRunID = otherJob, 7002 },
		"check run":        func(c *ReviewedReportProducerClaim) { c.CheckRunID = 7002 },
		"artifact":         func(c *ReviewedReportProducerClaim) { c.ArtifactID = 504 },
		"shard":            func(c *ReviewedReportProducerClaim) { c.Shard = "another" },
		"retry":            func(c *ReviewedReportProducerClaim) { c.Retry++ },
		"archive length":   func(c *ReviewedReportProducerClaim) { c.ArchiveBytes++ },
		"archive digest":   func(c *ReviewedReportProducerClaim) { c.ArchiveSHA256[0] ^= 1 },
		"entry name":       func(c *ReviewedReportProducerClaim) { c.EntryName = "reports/two.xml" },
		"entry length":     func(c *ReviewedReportProducerClaim) { c.EntryBytes++ },
		"entry digest":     func(c *ReviewedReportProducerClaim) { c.EntrySHA256[0] ^= 1 },
		"unreviewed cases": func(c *ReviewedReportProducerClaim) { c.Cases = nil },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := append([]ReviewedReportProducerClaim(nil), claims...)
			change(&candidate[0])
			if got := PreflightReviewedReportProducers(m, candidate, jobs); got != ErrReportProducerPreflight {
				t.Fatalf("incorrect claim not refused: %v", got)
			}
		})
	}
	if PreflightReviewedReportProducers(m, claims[:2], jobs) != ErrReportProducerPreflight ||
		PreflightReviewedReportProducers(m, append(claims, claims[0]), jobs) != ErrReportProducerPreflight ||
		PreflightReviewedReportProducers(m, claims, jobs[:1]) != ErrReportProducerPreflight {
		t.Fatal("missing or repeated source evidence did not refuse the whole set")
	}
	repeatedCheck := []ObservedReportProducerJob{{Job: otherJob, CheckRunID: 7001}, {Job: job, CheckRunID: 7001}}
	secondAttempt := jobs[0]
	secondAttempt.Job.Attempt.Attempt++
	if PreflightReviewedReportProducers(m, claims, repeatedCheck) != ErrReportProducerPreflight ||
		PreflightReviewedReportProducers(m, claims, []ObservedReportProducerJob{secondAttempt, jobs[1]}) != ErrReportProducerPreflight {
		t.Fatal("ambiguous check-run membership or cross-attempt observed jobs accepted")
	}
}

func TestPreflightDoesNotReplaceExactArchiveVerification(t *testing.T) {
	const jobID, checkID = 9001, 7001
	job := cihealth.JobKey{Attempt: fixtureAttemptKey, JobID: jobID}
	jobs := []ObservedReportProducerJob{{Job: job, CheckRunID: checkID}}
	failed := []byte(`<testsuite><testcase name="unit"><failure/></testcase></testsuite>`)
	passed := []byte(`<testsuite><testcase name="integration"/></testsuite>`)
	m, archives := fixtureManifest(t, fixtureAttemptKey,
		fixtureArtifact{id: 500, job: jobID, shard: "unit", entry: "reports/unit.xml", xml: failed},
		fixtureArtifact{id: 501, job: jobID, shard: "integration", entry: "reports/integration.xml", xml: passed},
	)
	// A fixture issuer derives the pins from the original artifact and XML,
	// not from the manifest row being checked.
	claim := func(id int64, shard, name string, original []byte, body []byte) ReviewedReportProducerClaim {
		return ReviewedReportProducerClaim{
			Job: job, CheckRunID: checkID, ArtifactID: id, Shard: shard, Retry: 0,
			ArchiveBytes: int64(len(original)), ArchiveSHA256: sha256.Sum256(original),
			EntryName: name, EntryBytes: int64(len(body)), EntrySHA256: sha256.Sum256(body),
		}
	}
	claims := []ReviewedReportProducerClaim{
		claim(500, "unit", "reports/unit.xml", archives[0].Bytes, failed),
		claim(501, "integration", "reports/integration.xml", archives[1].Bytes, passed),
	}
	if err := PreflightReviewedReportProducers(m, claims, jobs); err != nil {
		t.Fatal(err)
	}
	input := IngestInput{Scope: fixtureScope{fixtureAttemptKey: true}, Manifest: m, Archives: archives}
	got, err := IngestReports(t.Context(), input)
	if err != nil || len(got.Proved) != 2 || got.Proved[0].Report.Summary().Failed != 1 || got.Proved[1].Report.Summary().Passed != 1 {
		t.Fatalf("distinct shard claims did not ingest exact reports: proved=%d err=%v", len(got.Proved), err)
	}
	changed := append([]byte(nil), archives[1].Bytes...)
	changed[len(changed)-1] ^= 1
	input.Archives = []ReportArchive{archives[0], {ArtifactID: 501, Bytes: changed}}
	if got, err := IngestReports(t.Context(), input); err != ErrReportIngest || len(got.Proved) != 0 {
		t.Fatalf("matching producer claims exempted the archive from verification: proved=%d err=%v", len(got.Proved), err)
	}
}
