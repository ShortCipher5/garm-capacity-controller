//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

func TestBoundNeutralAttemptRequiresExactCompletionAndSealedScope(t *testing.T) {
	ctx := t.Context()
	repo := demandrepair.Repository{GarmID: "garm-repo", Host: "github.example", Owner: "owner", Name: "repo"}
	const base = "/repos/owner/repo/actions"
	const attemptPath = base + "/runs/12/attempts/3"
	const jobPath = base + "/jobs/9007199254741001"
	const jobID, runnerID int64 = 9007199254741001, 9007199254741009
	now := time.Now().UTC().Truncate(time.Second)
	start, end := now.Add(-time.Minute), now.Add(-time.Second)
	var endpoint string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("unexpected unscoped GitHub fixture read")
			w.WriteHeader(403)
			return
		}
		member := map[string]any{"id": jobID, "run_id": 12, "runner_id": runnerID, "runner_name": "runner-a", "status": "completed", "conclusion": "success", "started_at": start, "completed_at": end}
		switch r.URL.Path {
		case attemptPath:
			fmt.Fprintf(w, `{"id":12,"workflow_id":110,"run_attempt":3,"repository":{"id":42,"full_name":"owner/repo"},"status":"in_progress","run_started_at":%q}`, start.Format(time.RFC3339))
		case attemptPath + "/jobs":
			if r.URL.Query().Get("page") != "1" {
				t.Error("unexpected jobs page")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{member}})
		case jobPath:
			// The exact attempt collection carries membership even without
			// run_attempt in the direct job response.
			member["url"], member["run_url"] = endpoint+jobPath, endpoint+base+"/runs/12"
			_ = json.NewEncoder(w).Encode(member)
		default:
			t.Error("unexpected path", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	endpoint = server.URL
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	gh, err := demandrepair.NewGitHub(endpoint, repo.Host, "fixture", func(context.Context, string) (string, error) { return "fixture-token", nil }, &tls.Config{RootCAs: roots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer gh.Close()
	repos := []demandrepair.CIRepository{{Repository: repo, GitHubID: 42}}
	source, err := demandrepair.NewCIHealthSource(gh, repos)
	if err != nil {
		t.Fatal(err)
	}
	otherSource, err := demandrepair.NewCIHealthSource(gh, repos)
	if err != nil {
		t.Fatal(err)
	}
	job := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: source.SourceID(), RepositoryID: 42, WorkflowID: 110, RunID: 12, Attempt: 3}, JobID: jobID}
	q := demandrepair.ExactJobCompletionQuery{Job: job, RunnerID: runnerID, RunnerName: "runner-a"}
	receipt, err := source.ReadExactJobCompletion(ctx, repo.GarmID, q)
	if err != nil {
		t.Fatal(err)
	}
	exact, ok := receipt.Facts(source)
	if !ok {
		t.Fatal("authentic attempt receipt unavailable")
	}
	if _, ok := receipt.Facts(otherSource); ok {
		t.Fatal("equally named source reused receipt")
	}
	subject := neutralAttemptSubject{
		locator:  neutralAttemptQuery{garmRepo: repo.GarmID, query: q},
		terminal: demandrepair.JobLifecycle{Repository: repo, ExactJob: &job, JobID: jobID, RunID: 12, RunAttempt: 3, RunnerID: runnerID, RunnerName: "runner-a", Status: "completed", Conclusion: "success", StartedAt: start, CompletedAt: &end},
		want: neutralCaptureExpectation{
			Envelope:      NativeExecutionEnvelope{PermitID: strings.Repeat("1", 32), DomainID: strings.Repeat("d", 64), PolicyDigest: strings.Repeat("f", 64), ReconciliationEpoch: 1, DomainBindingSequence: 2, NativeName: "runner-a"},
			ParentClaimID: strings.Repeat("b", 64), EnvelopeDigest: strings.Repeat("c", 64), StockSourceIdentity: strings.Repeat("e", 64),
			StockPoolID: "10000000-0000-4000-8000-000000000001", StockInstanceID: "10000000-0000-4000-8000-000000000002",
			Launch: neutralLaunchRecord{Facts: nativeapi.ProtectedLaunchFacts{
				ResourceID: "10000000-0000-4000-8000-000000000003", BootID: "10000000-0000-4000-8000-000000000004", StartTicks: 6, CgroupDevice: 0, CgroupInode: 8, RunnerAgentID: runnerID, ManifestSHA256: strings.Repeat("a", 64),
			}},
			Stop: NativeRetirementClaim{ID: strings.Repeat("2", 64), IntentDigest: strings.Repeat("3", 64), ClaimedAt: end.Add(time.Millisecond)},
		},
	}
	subject.want.Settlement.Record.OperationID = "10000000-0000-4000-8000-000000000005"
	active := subject.terminal
	active.Status, active.Conclusion, active.CompletedAt = "in_progress", "", nil
	active.ObservedAt = start.Add(time.Second)
	if got, ok := neutralAttemptLocator(subject.want, active, subject.terminal, source); !ok || got != subject.locator {
		t.Fatal("persisted active and exact terminal history did not derive lookup")
	}
	legacyActive := active
	legacyActive.ExactJob = nil
	if _, ok := neutralAttemptLocator(subject.want, legacyActive, subject.terminal, source); ok {
		t.Fatal("legacy active locator was treated as exact evidence")
	}
	for _, change := range []func(*cihealth.JobKey){
		func(v *cihealth.JobKey) { v.Attempt.Source = "other" },
		func(v *cihealth.JobKey) { v.Attempt.RepositoryID++ },
		func(v *cihealth.JobKey) { v.Attempt.WorkflowID++ },
		func(v *cihealth.JobKey) { v.Attempt.RunID++ },
		func(v *cihealth.JobKey) { v.Attempt.Attempt++ },
		func(v *cihealth.JobKey) { v.JobID++ },
	} {
		different := active
		key := *active.ExactJob
		change(&key)
		different.ExactJob = &key
		if _, ok := neutralAttemptLocator(subject.want, different, subject.terminal, source); ok {
			t.Fatal("different full active key matched")
		}
	}
	late := active
	late.ObservedAt = end
	if _, ok := neutralAttemptLocator(subject.want, late, subject.terminal, source); ok {
		t.Fatal("late active evidence was accepted")
	}
	other := active
	other.RunAttempt++
	if _, ok := neutralAttemptLocator(subject.want, other, subject.terminal, source); ok {
		t.Fatal("different active attempt was accepted")
	}
	old := subject.want
	old.Stop.ClaimedAt = end
	if _, ok := neutralAttemptLocator(old, active, subject.terminal, source); ok {
		t.Fatal("job completed at or after claimed STOP")
	}
	if !neutralAttemptRepositoryMatches(repos, subject.terminal) || !exactNeutralAttemptMatch(subject, exact) {
		t.Fatal("authentic matching completion was refused")
	}
	for _, change := range []func(*demandrepair.ExactJobCompletionFacts){
		func(v *demandrepair.ExactJobCompletionFacts) { v.Job.Attempt.Attempt++ },
		func(v *demandrepair.ExactJobCompletionFacts) { v.Job.Attempt.RepositoryID++ },
		func(v *demandrepair.ExactJobCompletionFacts) { v.Job.Attempt.WorkflowID++ },
		func(v *demandrepair.ExactJobCompletionFacts) { v.Job.Attempt.Source = "another" },
		func(v *demandrepair.ExactJobCompletionFacts) { v.Job.JobID++ },
		func(v *demandrepair.ExactJobCompletionFacts) { v.RunnerID++ },
		func(v *demandrepair.ExactJobCompletionFacts) { v.StartedAt = v.StartedAt.Add(time.Nanosecond) },
		func(v *demandrepair.ExactJobCompletionFacts) { v.CompletedAt = v.CompletedAt.Add(time.Nanosecond) },
		func(v *demandrepair.ExactJobCompletionFacts) { v.Conclusion = "failure" },
	} {
		bad := exact
		change(&bad)
		if exactNeutralAttemptMatch(subject, bad) {
			t.Fatal("different job proof matched")
		}
	}
	legacy := subject
	legacy.terminal.ExactJob = nil
	if exactNeutralAttemptMatch(legacy, exact) || neutralAttemptRepositoryMatches(repos, legacy.terminal) {
		t.Fatal("direct legacy job promoted")
	}
	// This is a source-level scope projection fixture, not installed
	// cgroup/runner evidence or a claim about counter timing.
	utc := func(i time.Duration) string { return start.Add(i * time.Second).Format(time.RFC3339Nano) }
	first, second := uint64(10), uint64(20)
	req := neutralcapture.Request{Version: neutralcapture.Version, Scope: neutralWireExpectation(subject.want).Scope, StartedAt: utc(0), SealedAt: utc(3),
		Points: []neutralcapture.Point{{Device: 0, Inode: 8, Before: utc(1), After: utc(1), CPU: &first}, {Device: 0, Inode: 8, Before: utc(2), After: utc(2), CPU: &second}}}
	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(wire)
	subject.capture = pendingNeutralCapture{Payload: wire, Digest: hex.EncodeToString(h[:])}
	if got, ok := decodeBoundNeutralAttempt(subject); !ok || got.Scope != req.Scope {
		t.Fatal("original sealed scope did not match")
	}
	for _, alter := range []func(*neutralAttemptSubject){
		func(v *neutralAttemptSubject) { v.want.Launch.Facts.CgroupInode++ },
		func(v *neutralAttemptSubject) { v.want.Launch.Facts.CgroupDevice++ },
		func(v *neutralAttemptSubject) { v.want.Launch.Facts.BootID = v.want.Launch.Facts.ResourceID },
		func(v *neutralAttemptSubject) { v.want.Envelope.PermitID = strings.Repeat("9", 32) },
		func(v *neutralAttemptSubject) {
			v.capture.Payload = append(bytes.Clone(v.capture.Payload), []byte(" ")...)
		},
	} {
		bad := subject
		alter(&bad)
		if _, ok := decodeBoundNeutralAttempt(bad); ok {
			t.Fatal("unqualified stored scope married to authentic job")
		}
	}
	// Fresh, exact remote identity alone cannot bypass local pre-record,
	// settled STOP, outbox or persisted job history.
	store := placementFixture(t)
	if _, err := store.pendingNeutralAttemptQuery(ctx, req.Scope.PermitID, source); !errors.Is(err, errNeutralPermit) {
		t.Fatal("unrecorded permit derived lookup", err)
	}
	if _, err := store.bindPendingNeutralAttempt(ctx, req.Scope.PermitID, source, receipt); !errors.Is(err, errNeutralPermit) {
		t.Fatal("receipt bypassed missing ledger lineage", err)
	}
	if _, err := store.bindPendingNeutralAttempt(ctx, req.Scope.PermitID, source, demandrepair.ExactJobCompletion{}); !errors.Is(err, errNeutralPermit) {
		t.Fatal("unminted receipt accepted", err)
	}
}
