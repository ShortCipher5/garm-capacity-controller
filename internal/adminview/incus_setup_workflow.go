package adminview

import "github.com/ShortCipher5/garm-capacity-controller/internal/admission"

// incusSetupWorkflow is a read-only projection of owned observations. It
// cannot grant authority, enroll a host, or imply that placement is enabled.
type incusSetupWorkflow struct {
	Verify        incusSetupWorkflowStep `json:"verify"`
	Prerequisites incusSetupWorkflowStep `json:"prerequisites"`
	Enrollment    incusSetupWorkflowStep `json:"enrollment"`
	Linkage       incusSetupWorkflowStep `json:"linkage"`
}

type incusSetupWorkflowStep struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type incusSetupWorkflowInput struct {
	attempt         admission.IncusSetupAttempt
	journalKnown    bool
	held            bool
	running         bool
	inspected       bool
	freshReview     bool
	dependencyProof bool
	routeVerified   bool
	hasConnector    bool
}

func projectIncusSetupWorkflow(in incusSetupWorkflowInput) incusSetupWorkflow {
	out := incusSetupWorkflow{
		Verify:        incusSetupWorkflowStep{"review_required", "Inspect the pinned target to see its current state."},
		Prerequisites: incusSetupWorkflowStep{"review_required", "A fresh exact plan is required before any apply."},
		Enrollment:    incusSetupWorkflowStep{"not_configured", "No reviewed connector is configured for this setup target."},
		Linkage:       incusSetupWorkflowStep{"not_configured", "No repository or pool linkage has been issued by this workflow."},
	}
	if in.hasConnector {
		out.Enrollment = incusSetupWorkflowStep{"review_required", "A current authenticated connector and a separate enrollment receipt are required."}
	}
	if in.inspected {
		out.Verify = incusSetupWorkflowStep{"verified", "The pinned target was inspected. This does not authorize host changes."}
	}
	if !in.journalKnown || in.held {
		out.Prerequisites = incusSetupWorkflowStep{"held", "The prior installation outcome could not be settled. Inspection does not clear the hold."}
		if in.journalKnown && in.running && in.attempt.Status == "unknown" {
			out.Prerequisites = incusSetupWorkflowStep{"pending", "An approved operation is running. Wait for its exact recorded outcome."}
		}
		if in.hasConnector {
			out.Enrollment = incusSetupWorkflowStep{"held", "Do not enroll while the prerequisite outcome is unresolved."}
		}
		return out
	}
	switch in.attempt.Status {
	case "verified":
		out.Prerequisites = incusSetupWorkflowStep{"complete", "The previous approved prerequisite operation was verified. Review any new changes separately."}
	case "changed":
		out.Prerequisites = incusSetupWorkflowStep{"review_required", "The host changed since approval. Inspect again before applying."}
	case "refused":
		out.Prerequisites = incusSetupWorkflowStep{"failed", "The previous plan was refused. Inspect the target before another request."}
	}
	if in.dependencyProof {
		out.Prerequisites = incusSetupWorkflowStep{"review_required", "Package evidence was inspected; no package installation is authorized."}
	}
	if in.freshReview {
		out.Prerequisites = incusSetupWorkflowStep{"awaiting_approval", "Review the exact changes and explicitly confirm before applying."}
	}
	if in.hasConnector && in.routeVerified {
		out.Enrollment = incusSetupWorkflowStep{"verified", "The connector reached the same authenticated daemon. This is not a completed enrollment."}
	}
	return out
}
