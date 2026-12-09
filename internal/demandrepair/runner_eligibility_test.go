package demandrepair

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestObserveRunnerEligibilityRegistrationAndRuntime(t *testing.T) {
	const pinnedSHA = "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"
	baseQuery := RunnerEligibilityQuery{
		RunnerRelease:         "2.338.2",
		RunnerArch:            "x64",
		ExpectedArchiveSHA256: pinnedSHA,
		AllowedWorkflowIDs:    []int64{40},
		RunnerID:              123,
		RunnerName:            "runner-a",
	}

	makeHandler := func(servedFile, servedSHA, wfState string, runnersJSON string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("non-GET method %s on read-only eligibility check", r.Method)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			switch r.URL.Path {
			case "/repos/owner/repo":
				fmt.Fprintf(w, `{"id":%d,"name":"repo","full_name":"owner/repo","owner":{"id":7,"login":"owner"}}`, ciRepoID)
			case "/repos/owner/repo/actions/runners/downloads":
				fmt.Fprintf(w, `[{"os":"linux","architecture":"x64","filename":%q,"sha256_checksum":%q}]`, servedFile, servedSHA)
			case "/repos/owner/repo/actions/workflows/40":
				fmt.Fprintf(w, `{"id":40,"name":"controlled-test","state":%q}`, wfState)
			case "/repos/owner/repo/actions/runners":
				_, _ = w.Write([]byte(runnersJSON))
			default:
				http.NotFound(w, r)
			}
		}
	}

	// 1. Exact accepted release + matching checksum + active pinned workflow + clean runner inventory -> eligible!
	sGood := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", `{"runners":[{"id":123,"name":"runner-a","os":"linux"}]}`))
	rep, err := sGood.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err != nil || !rep.RegistrationEligible || !rep.RuntimeEligible || rep.GitHubServedRelease != "2.338.2" {
		t.Fatalf("expected eligible report, got %+v (%v)", rep, err)
	}

	// 2. GitHub serving different release (e.g. 2.339.0) -> registration held!
	sOld := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.339.0.tar.gz", pinnedSHA, "active", `{"runners":[]}`))
	rep, err = sOld.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err == nil || rep.RegistrationEligible || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "runner_release_not_accepted_by_github") {
		t.Fatalf("unaccepted release did not hold: %+v (%v)", rep, err)
	}

	// 3. Checksum mismatch -> registration held!
	sBadSHA := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", strings.Repeat("f", 64), "active", `{"runners":[]}`))
	rep, err = sBadSHA.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err == nil || rep.RegistrationEligible || !slices.Contains(rep.HoldReasons, "runner_archive_checksum_mismatch") {
		t.Fatalf("archive checksum mismatch did not hold: %+v (%v)", rep, err)
	}

	// 4. Disabled controlled test workflow -> runtime held!
	sDisabledWF := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "disabled_manually", `{"runners":[]}`))
	rep, err = sDisabledWF.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err == nil || !rep.RegistrationEligible || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "controlled_test_workflow_not_active:40") {
		t.Fatalf("disabled workflow did not hold runtime eligibility: %+v (%v)", rep, err)
	}

	// 5. Same-name replacement runner conflict -> runtime held!
	sConflict := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", `{"runners":[{"id":999,"name":"runner-a","os":"linux"}]}`))
	rep, err = sConflict.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err == nil || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "registered_runner_same_name_conflict") {
		t.Fatalf("same-name runner conflict did not hold runtime eligibility: %+v (%v)", rep, err)
	}
}
