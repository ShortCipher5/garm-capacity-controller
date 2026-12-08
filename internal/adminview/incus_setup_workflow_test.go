package adminview

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestIncusSetupWorkflowDoesNotPromoteInspectionIntoApplyOrEnrollment(t *testing.T) {
	tests := []struct {
		name                       string
		in                         incusSetupWorkflowInput
		verify, dependency, enroll string
	}{
		{"verified package archive alone", incusSetupWorkflowInput{
			journalKnown: true, inspected: true, dependencyProof: true, hasConnector: true,
		}, "verified", "review_required", "review_required"},
		{"reviewed existing apply", incusSetupWorkflowInput{
			journalKnown: true, inspected: true, freshReview: true,
		}, "verified", "awaiting_approval", "not_configured"},
		{"held even with positive observations", incusSetupWorkflowInput{
			journalKnown: true, inspected: true, held: true, freshReview: true,
			routeVerified: true, hasConnector: true,
		}, "verified", "held", "held"},
		{"journal unavailable", incusSetupWorkflowInput{
			inspected: true, freshReview: true, routeVerified: true, hasConnector: true,
		}, "verified", "held", "held"},
		{"active approved attempt", incusSetupWorkflowInput{
			journalKnown: true, held: true, running: true, attempt: admission.IncusSetupAttempt{Status: "unknown"},
		}, "review_required", "pending", "not_configured"},
		{"prior accepted apply and exact connector read", incusSetupWorkflowInput{
			journalKnown: true, inspected: true, attempt: admission.IncusSetupAttempt{Status: "verified"},
			hasConnector: true, routeVerified: true,
		}, "verified", "complete", "verified"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := projectIncusSetupWorkflow(tc.in)
			if got.Verify.State != tc.verify || got.Prerequisites.State != tc.dependency ||
				got.Enrollment.State != tc.enroll || got.Linkage.State != "not_configured" {
				t.Fatalf("incorrect authority projection: %+v", got)
			}
		})
	}
}
