package adminview

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestRetainedResourcePublisherInvalidatesOnTimingCommit(t *testing.T) {
	const route = "/admin/api/v1/ci-health/sizing"
	now := time.Now().UTC().Truncate(time.Second)
	h, _, token := fixture(t)
	s, err := NewCISizingSnapshot([]CIHealthRepository{{"github", 12}})
	if err != nil || h.SetCISizingSnapshot(s) != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return now }
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	db, e := cihealth.OpenHistory(t.Context(), cihealth.HistoryInput{Enabled: true, Root: root, Initialize: true})
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	scope := cihealth.HistoryScope{Source: "github", RepositoryID: 12, WorkflowID: 3}
	k := cihealth.AttemptKey{Source: scope.Source, RepositoryID: 12, WorkflowID: 3, RunID: 101, Attempt: 1}
	c := cihealth.Clock{Phase: cihealth.Completed, Conclusion: cihealth.ConclusionFailure, StartedAt: now.Add(-2 * time.Minute), CompletedAt: now.Add(-time.Minute), ObservedAt: now}
	a := cihealth.AttemptFacts{Key: k, Clock: c, AsOf: now, Jobs: []cihealth.JobFacts{{Key: cihealth.JobKey{Attempt: k, JobID: 1010}, Clock: c}}}
	v := cihealth.HistoryCursor{Revision: 1}
	if e = db.Apply(t.Context(), scope, cihealth.HistoryCursor{}, v, []cihealth.AttemptFacts{a}, now); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	key := cihealth.WorkflowResourceKey{Scope: cihealth.TrendScope(scope), DefinitionDigest: strings.Repeat("a", 64), JobDefinition: "build", Runner: cihealth.SizingCohortIdentity{Profile: "build", Revision: "v1"}}
	sel := cihealth.WorkflowResourceSelection{Key: key, Cursor: v, Shape: cihealth.JobSizingShape{CPUMilli: 1000, RAMBytes: 1 << 30}, Window: cihealth.JobSizingReviewWindow{From: now.Add(-time.Hour), AsOf: now, LatestCompletionMaxAge: time.Minute}, Reviewed: true, Coverage: cihealth.TrendCoverageComplete}
	if err = s.PublishRetainedWorkflowResources(ctx, db, sel); err != nil {
		t.Fatal(err)
	}
	before := request(t, h, "GET", route, token)
	if before.Code != 200 || !strings.Contains(before.Body.String(), `"coverage":"partial"`) {
		t.Fatal(before.Code, before.Body.String())
	}
	if e = db.Apply(ctx, scope, v, cihealth.HistoryCursor{Revision: 2}, nil, now); e != nil {
		t.Fatal(e)
	}
	if after := request(t, h, "GET", route, token).Body.String(); !strings.Contains(after, `"state":"unavailable"`) {
		t.Fatal(after)
	}
}
