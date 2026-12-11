package adminview

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

func TestCISizingPublishCohortsServesAllApprovedCohortsAtomically(t *testing.T) {
	h, _, token := fixture(t)
	s, err := NewCISizingSnapshot([]CIHealthRepository{{"github", 12}, {"github", 13}})
	if err != nil || h.SetCISizingSnapshot(s) != nil {
		t.Fatalf("attach: %v", err)
	}
	at := time.Now().UTC().Add(-time.Second).Truncate(time.Second)
	first := ciSizingAdvisoryFixture(at)
	second := ciSizingAdvisoryFixture(at)
	second.Scope.RepositoryID = 13
	second.Identity = cihealth.SizingCohortIdentity{Profile: "heavy", Revision: "2"}
	second.Confidence = cihealth.JobSizingConfidenceModerate
	second.ConfidenceReason = cihealth.JobSizingConfidenceReasonModerateGate
	second.RunnerSize = cihealth.JobSizingRunnerSizeAdvice{State: cihealth.JobSizingTierAdvised, Current: "medium", Recommended: "heavy", Reason: cihealth.JobSizingTierReasonLargerFits}
	second.RightSizingReview = cihealth.JobSizingRightSizingReview{State: cihealth.JobSizingRightSizingNotCandidate, Reason: cihealth.JobSizingRightSizingReasonIncrease}

	foreign := second
	foreign.Scope.RepositoryID = 99
	if err := s.PublishCohorts(at, []cihealth.JobSizingAdvisory{first, foreign}); err == nil {
		t.Fatal("foreign cohort must reject the entire publication")
	}
	if err := s.PublishCohorts(at, []cihealth.JobSizingAdvisory{first, second}); err != nil {
		t.Fatal(err)
	}
	res := request(t, h, "GET", "/admin/api/v1/ci-health/sizing", token)
	if res.Code != 200 {
		t.Fatalf("status %d", res.Code)
	}
	var decoded struct {
		State   string         `json:"state"`
		Sizing  ciSizingView   `json:"sizing"`
		Cohorts []ciSizingView `json:"cohorts"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.State != "observed" || len(decoded.Cohorts) != 2 ||
		decoded.Sizing.Scope.Repository != "12" || decoded.Cohorts[1].Scope.Repository != "13" ||
		decoded.Cohorts[1].Confidence != cihealth.JobSizingConfidenceModerate ||
		decoded.Cohorts[1].RunnerSize.Recommended != "heavy" ||
		decoded.Cohorts[0].Confidence != cihealth.JobSizingConfidenceInsufficient {
		t.Fatalf("unexpected cohort projection: %s", res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `"right_sizing_review":{"state":"not_candidate"`) {
		t.Fatalf("missing explicit right-sizing review state: %s", res.Body.String())
	}
}
