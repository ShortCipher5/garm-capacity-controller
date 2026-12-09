package demandrepair

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// RunnerEligibilityQuery specifies the pinned stock actions/runner release,
// archive digest, controlled workflow IDs, and optional runner identity to
// verify read-only against GitHub's repository APIs during preflight.
type RunnerEligibilityQuery struct {
	RunnerRelease         string
	RunnerArch            string
	ExpectedArchiveSHA256 string
	AllowedWorkflowIDs    []int64
	RunnerID              int64
	RunnerName            string
}

// RunnerEligibilityReport is the strictly read-only result of verifying
// repository registration eligibility (GitHub served runner release & archive
// checksum) and runtime eligibility (active pinned controlled test workflows
// and runner inventory consistency).
type RunnerEligibilityReport struct {
	RepositoryID              int64     `json:"repository_id"`
	GitHubServedRelease       string    `json:"github_served_release,omitempty"`
	GitHubServedArchiveSHA256 string    `json:"github_served_archive_sha256,omitempty"`
	RegistrationEligible      bool      `json:"registration_eligible"`
	RuntimeEligible           bool      `json:"runtime_eligible"`
	ActiveWorkflowIDs         []int64   `json:"active_workflow_ids,omitempty"`
	HoldReasons               []string  `json:"hold_reasons,omitempty"`
	ObservedAt                time.Time `json:"observed_at"`
}

// ObserveRunnerEligibility performs strictly read-only GET requests against
// GitHub for an already-enrolled repository pin:
//  1. Repository metadata (`GET /repos/{owner}/{repo}`) matching GitHubID.
//  2. Registration eligibility (`GET /repos/{owner}/{repo}/actions/runners/downloads`)
//     confirming GitHub currently serves and accepts the exact pinned Linux
//     runner release and archive SHA-256 for this repository.
//  3. Workflow runtime eligibility (`GET /repos/{owner}/{repo}/actions/workflows/{id}`)
//     confirming every pinned controlled test workflow exists and is active.
//  4. Runner inventory check (`GET /repos/{owner}/{repo}/actions/runners`)
//     confirming read access and zero conflicting runner identity.
func (s *CIHealthSource) ObserveRunnerEligibility(ctx context.Context, locator string, q RunnerEligibilityQuery) (RunnerEligibilityReport, error) {
	now := time.Now().UTC()
	report := RunnerEligibilityReport{ObservedAt: now}
	if s == nil || ctx == nil || ctx.Err() != nil ||
		q.RunnerRelease == "" || (q.RunnerArch != "x64" && q.RunnerArch != "arm64") ||
		len(q.ExpectedArchiveSHA256) != 64 || len(q.AllowedWorkflowIDs) == 0 {
		report.HoldReasons = append(report.HoldReasons, "invalid_runner_eligibility_query")
		return report, ErrObservation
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
		report.HoldReasons = append(report.HoldReasons, "github_runner_download_missing")
	} else {
		if report.GitHubServedRelease != q.RunnerRelease {
			report.HoldReasons = append(report.HoldReasons, "runner_release_not_accepted_by_github")
		}
		if report.GitHubServedArchiveSHA256 != strings.ToLower(q.ExpectedArchiveSHA256) {
			report.HoldReasons = append(report.HoldReasons, "runner_archive_checksum_mismatch")
		}
	}
	if len(report.HoldReasons) == 0 {
		report.RegistrationEligible = true
	}

	// 2. Runtime eligibility: verify every pinned controlled-test-lane workflow is active.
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

	// 3. Runtime runner inventory check: verify runner API access and zero identity conflict.
	var runnersResp struct {
		Runners []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
			OS   string `json:"os"`
		} `json:"runners"`
	}
	runnersOK := true
	if err := s.client.get(ctx, ciRoot(r)+"/actions/runners", url.Values{"per_page": {"100"}}, &runnersResp); err != nil {
		runnersOK = false
		report.HoldReasons = append(report.HoldReasons, "github_runners_inventory_unavailable")
	} else {
		for _, item := range runnersResp.Runners {
			if q.RunnerName != "" && item.Name == q.RunnerName && q.RunnerID > 0 && item.ID != q.RunnerID {
				runnersOK = false
				report.HoldReasons = append(report.HoldReasons, "registered_runner_same_name_conflict")
			}
			if q.RunnerID > 0 && item.ID == q.RunnerID {
				if (q.RunnerName != "" && item.Name != q.RunnerName) || (item.OS != "" && !strings.EqualFold(item.OS, "linux")) {
					runnersOK = false
					report.HoldReasons = append(report.HoldReasons, "registered_runner_identity_mismatch")
				}
			}
		}
	}

	if report.RegistrationEligible && workflowsOK && runnersOK && len(report.HoldReasons) == 0 {
		report.RuntimeEligible = true
		return report, nil
	}
	return report, ErrObservation
}
