package cihealthreport

import (
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

var ErrReportProducerPreflight = errors.New("report producer claims do not match independent attempt evidence")

// ReviewedReportProducerClaim is one claim from an independently authenticated
// producer of the original artifact. CheckRunID must come from that producer,
// not from copying a value out of the job response or the report manifest.
// Every entry member and framework retry (including zero) must be explicit
// upstream. This in-memory type does not authenticate any of those assertions.
type ReviewedReportProducerClaim struct {
	Job           cihealth.JobKey
	CheckRunID    int64
	ArtifactID    int64
	Shard         string
	Retry         uint16
	ArchiveBytes  int64
	ArchiveSHA256 [sha256.Size]byte
	EntryName     string
	EntryBytes    int64
	EntrySHA256   [sha256.Size]byte
	Cases         []ReportManifestCase
}

// ObservedReportProducerJob holds the job/check-run pair from a separate,
// authorized exact-attempt GitHub jobs read. This must not be sourced from the
// producer, archive, manifest, public dashboard rows, or job naming conventions.
// No token, URL, authorization capability, or expiry travels in this projection.
type ObservedReportProducerJob struct {
	Job        cihealth.JobKey
	CheckRunID int64
}

// PreflightReviewedReportProducers compares one bounded set of authenticated
// producer claims and independently observed job/check-run pairs against the
// corresponding job-level rows of a manifest. Inputs must enumerate exactly the
// selected set of report-producing jobs and artifacts, in any order. Run-only
// rows may coexist but never get a producer match. Multiple shards or framework
// retries from one job must use different original artifact IDs and the same
// independently observed check-run ID.
//
// This is a consistency check only, before archive reads. It cannot verify the
// inputs' issuers, freshness, revocation, global replay, or completeness of the
// upstream plan, and a nil error is not a proof or ingestion authorization.
// Only an authorized adapter may assemble facts from real trusted sources.
// Exact downloaded bytes must still pass IngestReports.
func PreflightReviewedReportProducers(m ReportManifest, claims []ReviewedReportProducerClaim, jobs []ObservedReportProducerJob) error {
	const maximum = cihealth.MaxRetainedAttemptReports
	if len(claims) == 0 || len(claims) > maximum || len(jobs) == 0 ||
		len(jobs) > len(claims) || !m.valid() {
		return ErrReportProducerPreflight
	}
	attempt := cihealth.AttemptKey{
		Source: m.Source, RepositoryID: m.RepositoryID, WorkflowID: m.WorkflowID,
		RunID: m.RunID, Attempt: m.Attempt,
	}
	jobChecks := make(map[int64]int64, len(jobs))
	checkRuns := make(map[int64]bool, len(jobs))
	for _, job := range jobs {
		if job.Job.Attempt != attempt || job.Job.JobID <= 0 || job.CheckRunID <= 0 ||
			jobChecks[job.Job.JobID] != 0 || checkRuns[job.CheckRunID] {
			return ErrReportProducerPreflight
		}
		jobChecks[job.Job.JobID], checkRuns[job.CheckRunID] = job.CheckRunID, true
	}
	producers := make(map[int64]ReviewedReportProducerClaim, len(claims))
	for _, claim := range claims {
		if claim.ArtifactID <= 0 || claim.Job.Attempt != attempt || claim.CheckRunID <= 0 ||
			jobChecks[claim.Job.JobID] != claim.CheckRunID || !sourceAtom(claim.Shard) ||
			len(claim.Cases) > MaxCases {
			return ErrReportProducerPreflight
		}
		if _, duplicate := producers[claim.ArtifactID]; duplicate {
			return ErrReportProducerPreflight
		}
		producers[claim.ArtifactID] = claim
	}
	matchedJobs := make(map[int64]bool, len(jobs))
	for _, row := range m.Artifacts {
		if row.Job == nil {
			continue
		}
		claim, ok := producers[row.ArtifactID]
		if !ok || claim.Job.JobID != row.Job.JobID || claim.Shard != row.Job.Shard || claim.Retry != row.Job.Retry ||
			claim.ArchiveBytes != row.ArchiveBytes || claim.ArchiveSHA256 != row.ArchiveSHA256 ||
			claim.EntryName != row.EntryName || claim.EntryBytes != row.EntryBytes || claim.EntrySHA256 != row.EntrySHA256 ||
			!slices.Equal(claim.Cases, row.Cases) {
			return ErrReportProducerPreflight
		}
		delete(producers, row.ArtifactID)
		matchedJobs[claim.Job.JobID] = true
	}
	if len(producers) != 0 || len(matchedJobs) != len(jobChecks) {
		return ErrReportProducerPreflight
	}
	return nil
}
