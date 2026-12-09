package demandrepair

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

const (
	runnerInventoryPageSize = 100
	maxRunnerInventoryPages = 20
)

// RunnerEligibilityQuery specifies the pinned stock actions/runner release,
// archive digest, deprecation cutoffs, controlled workflow IDs, and optional
// runner identity to verify read-only against GitHub's repository APIs during
// preflight.
type RunnerEligibilityQuery struct {
	RunnerRelease            string
	RunnerArch               string
	ExpectedArchiveSHA256    string
	AllowedWorkflowIDs       []int64
	RunnerID                 int64
	RunnerName               string
	RequireExactRunnerID     bool
	RegistrationDeprecatedAt *time.Time
	RuntimeDeprecatedAt      *time.Time
	Now                      func() time.Time
}

// RunnerEligibilityReport is the strictly read-only result of verifying
// repository registration eligibility (GitHub served runner release, archive
// checksum, and deprecation dates) and runtime preflight eligibility (active
// pinned controlled test workflows and complete, conflict-free runner
// inventory).
//
// LiveAssignmentCertified is ALWAYS false: API preflight cannot substitute for
// real observed GitHub job assignment on a disposable installed host.
type RunnerEligibilityReport struct {
	RepositoryID              int64     `json:"repository_id"`
	GitHubServedRelease       string    `json:"github_served_release,omitempty"`
	GitHubServedArchiveSHA256 string    `json:"github_served_archive_sha256,omitempty"`
	RegistrationNotAfter      time.Time `json:"registration_not_after,omitempty"`
	RuntimeNotAfter           time.Time `json:"runtime_not_after,omitempty"`
	RegistrationEligible      bool      `json:"registration_eligible"`
	RuntimeEligible           bool      `json:"runtime_eligible"`
	InventoryComplete         bool      `json:"inventory_complete"`
	ObservedRunnerCount       int       `json:"observed_runner_count"`
	ExactRunnerIDFound        bool      `json:"exact_runner_id_found"`
	LiveAssignmentCertified   bool      `json:"live_assignment_certified"`
	RuntimeNotice             string    `json:"runtime_notice"`
	ActiveWorkflowIDs         []int64   `json:"active_workflow_ids,omitempty"`
	HoldReasons               []string  `json:"hold_reasons,omitempty"`
	ObservedAt                time.Time `json:"observed_at"`
}

func earlierCutoff(a time.Time, b *time.Time) time.Time {
	if b == nil || b.IsZero() {
		return a
	}
	if a.IsZero() || b.Before(a) {
		return b.UTC()
	}
	return a
}

// ObserveRunnerEligibility performs strictly read-only GET requests against
// GitHub for an already-enrolled repository pin:
//  1. Pinned release & archive metadata + registration/runtime deprecation dates.
//  2. Repository metadata (`GET /repos/{owner}/{repo}`) matching GitHubID.
//  3. Registration eligibility (`GET /repos/{owner}/{repo}/actions/runners/downloads`)
//     confirming GitHub currently serves the exact pinned Linux runner release
//     and archive SHA-256 for this repository.
//  4. Workflow runtime eligibility (`GET /repos/{owner}/{repo}/actions/workflows/{id}`)
//     confirming every pinned controlled test workflow exists and is active.
//  5. Complete paginated runner inventory (`GET /repos/{owner}/{repo}/actions/runners?per_page=100&page=N`)
//     holding on any truncated/incomplete inventory, detecting same-name
//     conflicts even before runner ID assignment, and verifying exact numeric
//     runner ID when present or required.
func (s *CIHealthSource) ObserveRunnerEligibility(ctx context.Context, locator string, q RunnerEligibilityQuery) (RunnerEligibilityReport, error) {
	nowFn := q.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	report := RunnerEligibilityReport{
		LiveAssignmentCertified: false,
		RuntimeNotice:           "API preflight checks download metadata, deprecation windows, workflow state, and complete runner inventory only; real GitHub job assignment remains installed acceptance evidence.",
		ObservedAt:              now,
	}
	if s == nil || ctx == nil || ctx.Err() != nil ||
		q.RunnerRelease == "" || (q.RunnerArch != "x64" && q.RunnerArch != "arm64") ||
		len(q.ExpectedArchiveSHA256) != 64 || len(q.AllowedWorkflowIDs) == 0 {
		report.HoldReasons = append(report.HoldReasons, "invalid_runner_eligibility_query")
		return report, ErrObservation
	}

	// 0. Check pinned archive approval and registration/runtime deprecation cutoffs.
	archive, archErr := protectedboot.ApprovedRunnerArchiveFor(q.RunnerRelease, q.RunnerArch)
	if archErr != nil || strings.ToLower(q.ExpectedArchiveSHA256) != archive.SHA256 {
		report.HoldReasons = append(report.HoldReasons, "unapproved_runner_release")
		return report, ErrObservation
	}
	regCutoff := earlierCutoff(archive.RegistrationNotAfter, q.RegistrationDeprecatedAt)
	runCutoff := earlierCutoff(archive.RuntimeNotAfter, q.RuntimeDeprecatedAt)
	report.RegistrationNotAfter = regCutoff
	report.RuntimeNotAfter = runCutoff
	regDeprecated := !regCutoff.IsZero() && !now.Before(regCutoff)
	runDeprecated := !runCutoff.IsZero() && !now.Before(runCutoff)
	if regDeprecated {
		report.HoldReasons = append(report.HoldReasons, "runner_release_registration_deprecated")
	}
	if runDeprecated {
		report.HoldReasons = append(report.HoldReasons, "runner_release_runtime_deprecated")
	}

	r, ok := s.enrolled(ctx, locator)
	if !ok {
		report.HoldReasons = append(report.HoldReasons, "repository_not_enrolled")
		return report, ErrObservation
	}
	ident, err := s.ObserveRepositoryIdentity(ctx, locator)
	if err != nil {
		report.HoldReasons = append(report.HoldReasons, "repository_identity_unverified")
		return report, ErrObservation
	}
	report.RepositoryID = ident.ID

	// 1. Registration eligibility: check exact GitHub served runner download for linux/<arch>.
	var downloads []struct {
		OS             string `json:"os"`
		Architecture   string `json:"architecture"`
		Filename       string `json:"filename"`
		SHA256Checksum string `json:"sha256_checksum"`
	}
	if err := s.client.get(ctx, ciRoot(r)+"/actions/runners/downloads", url.Values{}, &downloads); err != nil {
		report.HoldReasons = append(report.HoldReasons, "github_runner_downloads_unavailable")
		return report, ErrObservation
	}
	prefix := "actions-runner-linux-" + q.RunnerArch + "-"
	const suffix = ".tar.gz"
	foundDownload := false
	downloadOK := true
	for _, d := range downloads {
		if !strings.EqualFold(d.OS, "linux") || !strings.EqualFold(d.Architecture, q.RunnerArch) {
			continue
		}
		foundDownload = true
		if strings.HasPrefix(d.Filename, prefix) && strings.HasSuffix(d.Filename, suffix) {
			report.GitHubServedRelease = strings.TrimSuffix(strings.TrimPrefix(d.Filename, prefix), suffix)
		}
		report.GitHubServedArchiveSHA256 = strings.ToLower(strings.TrimSpace(d.SHA256Checksum))
		break
	}
	if !foundDownload || report.GitHubServedRelease == "" {
		downloadOK = false
		report.HoldReasons = append(report.HoldReasons, "github_runner_download_missing")
	} else {
		if report.GitHubServedRelease != q.RunnerRelease {
			downloadOK = false
			report.HoldReasons = append(report.HoldReasons, "runner_release_not_accepted_by_github")
		}
		if report.GitHubServedArchiveSHA256 != strings.ToLower(q.ExpectedArchiveSHA256) {
			downloadOK = false
			report.HoldReasons = append(report.HoldReasons, "runner_archive_checksum_mismatch")
		}
	}
	if downloadOK && !regDeprecated {
		report.RegistrationEligible = true
	}

	// 2. Runtime preflight: verify every pinned controlled-test-lane workflow is active.
	workflowsOK := true
	for _, wfID := range q.AllowedWorkflowIDs {
		if wfID <= 0 {
			workflowsOK = false
			report.HoldReasons = append(report.HoldReasons, "invalid_controlled_test_workflow_id")
			continue
		}
		var wf struct {
			ID    int64  `json:"id"`
			State string `json:"state"`
		}
		path := fmt.Sprintf("%s/actions/workflows/%d", ciRoot(r), wfID)
		if err := s.client.get(ctx, path, url.Values{}, &wf); err != nil || wf.ID != wfID || wf.State != "active" {
			workflowsOK = false
			report.HoldReasons = append(report.HoldReasons, fmt.Sprintf("controlled_test_workflow_not_active:%d", wfID))
			continue
		}
		report.ActiveWorkflowIDs = append(report.ActiveWorkflowIDs, wf.ID)
	}

	// 3. Complete paginated runner inventory check (never treat a truncated first page as clear).
	type ghRunner struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		OS   string `json:"os"`
	}
	seenIDs := make(map[int64]bool)
	observed := make([]ghRunner, 0)
	expectedTotal := -1
	inventoryComplete := false
	runnersOK := true

	for page := 1; page <= maxRunnerInventoryPages; page++ {
		var runnersResp struct {
			TotalCount *int       `json:"total_count"`
			Runners    []ghRunner `json:"runners"`
		}
		params := url.Values{
			"per_page": {strconv.Itoa(runnerInventoryPageSize)},
			"page":     {strconv.Itoa(page)},
		}
		if err := s.client.get(ctx, ciRoot(r)+"/actions/runners", params, &runnersResp); err != nil {
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_unavailable")
			break
		}
		if runnersResp.TotalCount == nil || *runnersResp.TotalCount < 0 {
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
			break
		}
		if expectedTotal == -1 {
			expectedTotal = *runnersResp.TotalCount
		} else if *runnersResp.TotalCount != expectedTotal {
			// Inventory changed mid-pagination; treat as incomplete and hold!
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
			break
		}
		if expectedTotal > maxRunnerInventoryPages*runnerInventoryPageSize {
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
			break
		}
		for _, item := range runnersResp.Runners {
			if item.ID <= 0 {
				runnersOK = false
				report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
				break
			}
			if !seenIDs[item.ID] {
				seenIDs[item.ID] = true
				observed = append(observed, item)
			}
		}
		if !runnersOK {
			break
		}
		if len(observed) == expectedTotal {
			inventoryComplete = true
			break
		}
		if len(runnersResp.Runners) == 0 || len(runnersResp.Runners) < runnerInventoryPageSize {
			// Short/empty page while len(observed) != expectedTotal -> truncated inventory!
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
			break
		}
	}
	if runnersOK && !inventoryComplete {
		runnersOK = false
		report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_incomplete")
	}
	report.InventoryComplete = inventoryComplete
	report.ObservedRunnerCount = len(observed)

	if runnersOK && inventoryComplete {
		for _, item := range observed {
			// Detect same-name conflict EVEN BEFORE runner ID assignment (RunnerID == 0)
			// as well as when RunnerID > 0!
			if q.RunnerName != "" && strings.EqualFold(item.Name, q.RunnerName) {
				if q.RunnerID == 0 || item.ID != q.RunnerID {
					runnersOK = false
					report.HoldReasons = append(report.HoldReasons, "registered_runner_same_name_conflict")
				}
			}
			if q.RunnerID > 0 && item.ID == q.RunnerID {
				report.ExactRunnerIDFound = true
				if (q.RunnerName != "" && item.Name != q.RunnerName) || (item.OS != "" && !strings.EqualFold(item.OS, "linux")) {
					runnersOK = false
					report.HoldReasons = append(report.HoldReasons, "registered_runner_identity_mismatch")
				}
			}
		}
		if q.RunnerID > 0 && q.RequireExactRunnerID && !report.ExactRunnerIDFound {
			runnersOK = false
			report.HoldReasons = append(report.HoldReasons, "registered_runner_id_not_found")
		}
	}

	if report.RegistrationEligible && !runDeprecated && workflowsOK && runnersOK && inventoryComplete && len(report.HoldReasons) == 0 {
		report.RuntimeEligible = true
		return report, nil
	}
	return report, ErrObservation
}
