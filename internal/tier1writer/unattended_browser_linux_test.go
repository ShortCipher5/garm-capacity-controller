//go:build linux

package tier1writer_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// checkRetiredTurnoverHistory joins the actual completion and kernel-sample
// ledger from this test to the same authenticated GitHub source used at intake.
func checkRetiredTurnoverHistory(t *testing.T, x *tier1writer.UnattendedFixture, receipts []tier1writer.GatewayDeleteResponse) {
	ctx := t.Context()
	t.Helper()
	original, jobs := x.TurnoverSource()
	readers := x.InitialHistoryReaders()
	first := readers.HistoryReader()
	snap, sizing, err := adminview.NewDirFleetSnapshots(readers)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Stop()
	defer sizing.Stop()
	// The ledger already holds the second repository's retired runner.
	// It cannot appear in this dashboard until the reader is approved.
	before := time.Now().UTC()
	prior, err := adminview.BuildDirFleetSizingAdvisories(ctx, x.Server.Store(), first, nil, before)
	if err != nil || len(prior) == 0 {
		t.Fatal("initial history unavailable", err)
	}
	for _, row := range prior {
		if row.Scope.RepositoryID != first.Repositories()[0].GitHubID {
			t.Fatal("unenrolled cohort reached the dashboard")
		}
	}
	if err := sizing.PublishDirFleetSizing(first, before, prior); err != nil {
		t.Fatal(err)
	}
	var repos []string
	for _, r := range original.Repositories() {
		repos = append(repos, r.GarmID)
		if readers.Reader(r.GarmID) == nil {
			if _, err := readers.ApprovedReader(r, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	source := readers.HistoryReader()
	if first.LifetimeActive() || source == first || source.SourceID() != original.SourceID() || len(source.Repositories()) != len(repos) {
		t.Fatal("dynamic dashboard lost approved source")
	}
	reviewed := time.Now().UTC()
	for i := range prior {
		prior[i].Window.AsOf = reviewed
	}
	if sizing.PublishDirFleetSizing(first, reviewed, prior) == nil || sizing.PublishDirFleetSizing(original, reviewed, prior) == nil || sizing.PublishCohorts(reviewed, prior) == nil {
		t.Fatal("retired or foreign reader refreshed fleet sizing")
	}
	// The source accepts GitHub query bounds with whole-second precision.
	end := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadFleetCycle(ctx, source, repos, end.Add(-time.Hour), end, nil)
	if err != nil || cycle.State() != cihealthsource.CycleObserved || len(cycle.Facts()) != len(receipts) {
		t.Fatalf("shared GitHub cycle: state=%v attempts=%d err=%v", cycle.State(), len(cycle.Facts()), err)
	}
	if err := snap.PublishDirFleetTiming(ctx, cycle, original, x.Server.Store()); err == nil {
		t.Fatal("same-origin reader borrowed another source's cycle")
	}
	if err := snap.PublishDirFleetTiming(ctx, cycle, source, x.Server.Store()); err != nil {
		t.Fatal(err)
	}
	// The A/B/A fixture runs only retries. They remain separately visible
	// but cannot supply primary evidence for a sizing target.
	asOf := time.Now().UTC()
	advisories, err := adminview.BuildDirFleetSizingAdvisories(ctx, x.Server.Store(), source, nil, asOf)
	if err != nil || len(advisories) < 2 {
		t.Fatalf("retired sizing history: %v (%d cohorts)", err, len(advisories))
	}
	retries := 0
	for _, a := range advisories {
		retries += a.Samples.Retried
		if a.Samples.Primary != 0 || a.Confidence != cihealth.JobSizingConfidenceInsufficient ||
			a.RunnerSize.State != cihealth.JobSizingTierUnavailable || a.Disk.Suggested != nil {
			t.Fatalf("unexpected retry advice: %+v", a)
		}
	}
	if retries != len(jobs) {
		t.Fatalf("retired sizing history has %d retries, want %d", retries, len(jobs))
	}
	if err := sizing.PublishDirFleetSizing(source, asOf, advisories); err != nil {
		t.Fatal(err)
	}
	snapshot, err := x.Server.Store().ReadSnapshot(ctx)
	if err != nil || snapshot.FleetSummary == nil || snapshot.FleetSummary.RecentLanes == nil || len(*snapshot.FleetSummary.RecentLanes) != len(receipts) || snapshot.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("final live fleet: %+v %v", snapshot.FleetSummary, err)
	}
	for i, receipt := range receipts {
		id := fmt.Sprint(jobs[i].JobID)
		idx := slices.IndexFunc(*snapshot.FleetSummary.RecentLanes, func(l admission.FleetLaneObservation) bool { return l.JobID == id })
		if idx < 0 {
			t.Fatalf("no lane for original job %s", id)
		}
		l := (*snapshot.FleetSummary.RecentLanes)[idx]
		if l.Release == nil || l.State != "released" || l.RequestKey != jobs[i].StageRequest || l.Release.Allocation != jobs[i].AllocationDigest || l.Release.Original != jobs[i].OriginalDigest || l.Release.StockRequest != receipt.Receipt.Request.Key || !l.Release.At.Equal(receipt.Receipt.ReleasedAt) {
			t.Fatalf("original job %s release: %+v vs %+v", id, l.Release, receipt.Receipt)
		}
	}
	assets := os.Getenv("GARM_TURNOVER_BROWSER_ASSETS")
	withBrowser := assets != ""
	if !withBrowser {
		assets = t.TempDir()
	}
	root, err := os.OpenRoot(assets)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	read := strings.Repeat("f", 64)
	admin, err := adminview.New(x.Server.Store(), read, root, false)
	if err != nil || admin.SetCIHealthSnapshot(snap) != nil || admin.SetCISizingSnapshot(sizing) != nil {
		t.Fatalf("same-ledger dashboard: %v", err)
	}
	dashboard := httptest.NewTLSServer(admin)
	defer dashboard.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, dashboard.URL+"/admin/api/v1/ci-health", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+read)
	request.Header.Set("Accept", "application/json")
	response, err := dashboard.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	type recordedJob struct {
		Conclusion *string                `json:"conclusion"`
		Job        string                 `json:"job_id"`
		Runner     string                 `json:"runner_id"`
		Usage      *cihealth.MeasuredWire `json:"measured_runner_allocation"`
	}
	var published struct {
		History struct {
			Jobs []recordedJob `json:"jobs"`
		} `json:"recorded_jobs"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&published) != nil || len(published.History.Jobs) != len(jobs) {
		t.Fatalf("CI Health handler did not publish all %d ledger jobs (status %d, got %d)", len(jobs), response.StatusCode, len(published.History.Jobs))
	}
	for _, j := range jobs {
		i := slices.IndexFunc(published.History.Jobs, func(v recordedJob) bool { return v.Job == fmt.Sprint(j.JobID) })
		if i < 0 || published.History.Jobs[i].Runner != fmt.Sprint(j.RunnerID) || published.History.Jobs[i].Usage == nil {
			t.Fatalf("CI Health handler lost job %d attribution or usage", j.JobID)
		}
		if published.History.Jobs[i].Conclusion != nil {
			t.Fatal("unexpected result without version negotiation")
		}
		disk := published.History.Jobs[i].Usage.Disk
		if disk.State != cihealth.VerifiedUsageVerified || disk.Version != cihealth.DiskWireVersion ||
			disk.Read == nil || disk.Read.Bytes != fmt.Sprint(j.JobID<<10) || disk.Read.Complete ||
			disk.Write == nil || disk.Write.Bytes != fmt.Sprint(j.JobID<<11) || disk.Write.Complete ||
			disk.Used == nil || disk.Used.SamplePeakBytes != fmt.Sprint(j.JobID<<20) || disk.Used.GaugeSamples != 2 {
			t.Fatalf("retired runner %d job %d disk attribution: %+v", j.RunnerID, j.JobID, disk)
		}
	}
	// Even a busy repository cannot suppress the independently leased
	// workflow from the second repository. Legacy readers get timing alone.
	restore := x.AddBusyHistory()
	busy, err := cihealthsource.ReadFleetCycle(ctx, source, repos, end.Add(-time.Hour), end, nil)
	restore()
	if err != nil || busy.State() != cihealthsource.CyclePartial {
		t.Fatalf("expected busy partial cycle: %v %v", busy.State(), err)
	}
	if err := snap.PublishDirFleetTiming(ctx, busy, source, x.Server.Store()); err != nil {
		t.Fatal(err)
	}
	for _, optIn := range []bool{false, true} {
		if optIn {
			request.Header.Set("X-GARM-CI-Partial-Assignments", "leased-v1")
		}
		res, err := dashboard.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		var partial struct {
			Coverage string `json:"coverage"`
			History  struct {
				Jobs    []recordedJob `json:"jobs"`
				Limited bool          `json:"selection_limited"`
			} `json:"recorded_jobs"`
		}
		err = json.NewDecoder(res.Body).Decode(&partial)
		res.Body.Close()
		if err != nil || partial.Coverage != "bounded_partial" || partial.History.Limited != optIn || (!optIn && len(partial.History.Jobs) > 0) || (optIn && len(partial.History.Jobs) != len(jobs)) {
			t.Fatalf("partial history opt-in=%v: %v %v %d jobs: %v", optIn, partial.Coverage, partial.History.Limited, len(partial.History.Jobs), err)
		}
	}
	if !withBrowser {
		return
	}
	spki := sha256.Sum256(dashboard.Certificate().RawSubjectPublicKeyInfo)
	state, err := x.Server.Store().ReadBrokerGrantState(ctx)
	if err != nil || state.Allocated.Global != (admission.Resources{}) {
		t.Fatalf("final balance: %+v %v", state.Allocated, err)
	}
	type browserJob struct {
		Job, Run, Attempt, Runner, Repository, Workflow int64
		Host, Profile                                   string
		Revision                                        int64
		AverageCPU, PeakCPU, MeanRAM, PeakRAM           uint64
	}
	var expected []browserJob
	for _, p := range jobs {
		host := slices.IndexFunc(x.Hosts, func(v *tier1writer.UnattendedHost) bool { return v.Spec.RepositoryID == p.RepositoryGarmID })
		if host < 0 {
			t.Fatal("missing host")
		}
		profile := state.PoolProfiles[x.Hosts[host].Spec.GARMPoolID]
		scope := cihealth.TrendScope{Source: source.SourceID(), RepositoryID: p.GitHubID, WorkflowID: p.WorkflowID}
		enrolled := source.Repositories()
		repoIdx := slices.IndexFunc(enrolled, func(r demandrepair.CIRepository) bool { return r.GitHubID == p.GitHubID })
		if repoIdx < 0 {
			t.Fatal("unknown GitHub repository")
		}
		history, _, err := x.Server.Store().GuardedDirJobHistory(ctx, scope, enrolled[repoIdx], time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(history, func(row admission.DirJobHistoryRow) bool {
			return row.Job.JobID == p.JobID && row.Job.Attempt.RunID == p.RunID && row.Job.Attempt.Attempt == p.Attempt
		})
		if i < 0 || history[i].Usage == nil || history[i].Usage.CPU == nil || history[i].Usage.RAMMean == nil || history[i].Usage.RAM == nil {
			t.Fatal("original measured job unavailable")
		}
		m := history[i].Usage
		expected = append(expected, browserJob{
			Job: p.JobID, Run: p.RunID, Attempt: p.Attempt, Runner: p.RunnerID, Repository: p.GitHubID, Workflow: p.WorkflowID,
			Host: x.Hosts[host].Spec.Host, Profile: profile.SizeProfile, Revision: profile.Sequence,
			AverageCPU: m.CPU.AverageMilliCPU, PeakCPU: m.CPU.PeakIntervalMilliCPU, MeanRAM: m.RAMMean.Bytes, PeakRAM: m.RAM.SampleMax,
		})
	}
	manifest, err := json.Marshal(map[string]any{"origin": dashboard.URL, "spki": base64.StdEncoding.EncodeToString(spki[:]), "read": read, "jobs": expected, "lanes": snapshot.FleetSummary.RecentLanes})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "turnover.json")
	if err := os.WriteFile(path, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../web/e2e/unattended-turnover.mjs", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("same-ledger browser: %v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
}
