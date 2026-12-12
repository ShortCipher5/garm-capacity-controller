package demandrepair

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestObserveRunnerEligibilityRegistrationAndRuntime(t *testing.T) {
	const pinnedSHA = "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"
	fixedNow := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	baseQuery := RunnerEligibilityQuery{
		RunnerRelease:         "2.338.2",
		RunnerArch:            "x64",
		ExpectedArchiveSHA256: pinnedSHA,
		AllowedWorkflowIDs:    []int64{40},
		RunnerID:              123,
		RunnerName:            "runner-a",
		RequireExactRunnerID:  true,
		Now:                   func() time.Time { return fixedNow },
	}

	makeHandler := func(servedFile, servedSHA, wfState string, runnersByPage map[string]string) http.HandlerFunc {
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
				page := r.URL.Query().Get("page")
				if page == "" {
					page = "1"
				}
				body, ok := runnersByPage[page]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(body))
			default:
				http.NotFound(w, r)
			}
		}
	}

	// 1. Exact accepted release + matching checksum + active pinned workflow + exact runner ID -> eligible,
	//    AND LiveAssignmentCertified is ALWAYS false!
	sGood := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", map[string]string{
		"1": `{"total_count":1,"runners":[{"id":123,"name":"runner-a","os":"linux"}]}`,
	}))
	rep, err := sGood.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err != nil || !rep.RegistrationEligible || !rep.RuntimeEligible || !rep.InventoryComplete || !rep.ExactRunnerIDFound || rep.LiveAssignmentCertified {
		t.Fatalf("expected eligible report with LiveAssignmentCertified=false, got %+v (%v)", rep, err)
	}

	// 2. Registration / runtime deprecation date passed -> held even if downloads endpoint still serves the tarball!
	pastReg := fixedNow.Add(-time.Hour)
	qDepReg := baseQuery
	qDepReg.RegistrationDeprecatedAt = &pastReg
	rep, err = sGood.ObserveRunnerEligibility(t.Context(), repo.GarmID, qDepReg)
	if err == nil || rep.RegistrationEligible || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "runner_release_registration_deprecated") {
		t.Fatalf("registration deprecation cutoff did not hold: %+v (%v)", rep, err)
	}
	pastRun := fixedNow.Add(-time.Minute)
	qDepRun := baseQuery
	qDepRun.RuntimeDeprecatedAt = &pastRun
	rep, err = sGood.ObserveRunnerEligibility(t.Context(), repo.GarmID, qDepRun)
	if err == nil || !rep.RegistrationEligible || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "runner_release_runtime_deprecated") {
		t.Fatalf("runtime deprecation cutoff did not hold: %+v (%v)", rep, err)
	}

	// 3. Pre-assignment same-name conflict (RunnerID == 0!) MUST be detected and held!
	sPreAssignConflict := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", map[string]string{
		"1": `{"total_count":1,"runners":[{"id":777,"name":"RUNNER-A","os":"linux"}]}`,
	}))
	qPre := baseQuery
	qPre.RunnerID = 0
	qPre.RequireExactRunnerID = false
	rep, err = sPreAssignConflict.ObserveRunnerEligibility(t.Context(), repo.GarmID, qPre)
	if err == nil || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "registered_runner_same_name_conflict") {
		t.Fatalf("pre-assignment same-name conflict was not detected: %+v (%v)", rep, err)
	}

	// 4. Exact runner ID required but missing -> held!
	sMissingID := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", map[string]string{
		"1": `{"total_count":0,"runners":[]}`,
	}))
	rep, err = sMissingID.ObserveRunnerEligibility(t.Context(), repo.GarmID, baseQuery)
	if err == nil || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "registered_runner_id_not_found") {
		t.Fatalf("missing exact runner ID did not hold: %+v (%v)", rep, err)
	}

	// 5. Multi-page runner inventory: conflict hiding on page 2 MUST be detected!
	page1Runners := make([]map[string]any, 0, 100)
	for i := 1; i <= 100; i++ {
		page1Runners = append(page1Runners, map[string]any{"id": 1000 + i, "name": fmt.Sprintf("other-%d", i), "os": "linux"})
	}
	p1Raw, _ := json.Marshal(map[string]any{"total_count": 101, "runners": page1Runners})
	p2Raw := `{"total_count":101,"runners":[{"id":9999,"name":"runner-a","os":"linux"}]}`
	sPagedConflict := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", map[string]string{
		"1": string(p1Raw),
		"2": p2Raw,
	}))
	rep, err = sPagedConflict.ObserveRunnerEligibility(t.Context(), repo.GarmID, qPre)
	if err == nil || !rep.InventoryComplete || rep.ObservedRunnerCount != 101 || !slices.Contains(rep.HoldReasons, "registered_runner_same_name_conflict") {
		t.Fatalf("page-2 same-name conflict was missed: %+v (%v)", rep, err)
	}

	// 6. Truncated/incomplete runner inventory (total_count=150 but page 2 empty) MUST HOLD!
	p1TruncRaw, _ := json.Marshal(map[string]any{"total_count": 150, "runners": page1Runners})
	sTruncated := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", pinnedSHA, "active", map[string]string{
		"1": string(p1TruncRaw),
		"2": `{"total_count":150,"runners":[]}`,
	}))
	rep, err = sTruncated.ObserveRunnerEligibility(t.Context(), repo.GarmID, qPre)
	if err == nil || rep.InventoryComplete || rep.RuntimeEligible || !slices.Contains(rep.HoldReasons, "github_runners_inventory_incomplete") {
		t.Fatalf("truncated inventory was treated as clear: %+v (%v)", rep, err)
	}

	// 7. GitHub serving different release or mismatched checksum -> held!
	sNewer := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.339.0.tar.gz", pinnedSHA, "active", map[string]string{
		"1": `{"total_count":0,"runners":[]}`,
	}))
	rep, err = sNewer.ObserveRunnerEligibility(t.Context(), repo.GarmID, qPre)
	if err == nil || rep.RegistrationEligible || !slices.Contains(rep.HoldReasons, "runner_release_not_accepted_by_github") {
		t.Fatalf("unaccepted release did not hold: %+v (%v)", rep, err)
	}
	sBadSHA := ciTestSource(t, makeHandler("actions-runner-linux-x64-2.338.2.tar.gz", strings.Repeat("f", 64), "active", map[string]string{
		"1": `{"total_count":0,"runners":[]}`,
	}))
	rep, err = sBadSHA.ObserveRunnerEligibility(t.Context(), repo.GarmID, qPre)
	if err == nil || rep.RegistrationEligible || !slices.Contains(rep.HoldReasons, "runner_archive_checksum_mismatch") {
		t.Fatalf("checksum mismatch did not hold: %+v (%v)", rep, err)
	}
}
