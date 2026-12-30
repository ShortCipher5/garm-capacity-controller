package main

import (
	"slices"
	"testing"
)

func TestLifecycleStudy(t *testing.T) {
	for _, mode := range []string{"ordered", "reordered", "late-registration", "completion-only", "reused-name"} {
		t.Run(mode, func(t *testing.T) {
			r, err := lifecycleRun(t.Context(), mode)
			if err != nil || r.ReleaseAuthorized || r.BeforeRestart.Runners != 1 || r.BeforeRestart != r.AfterRestart {
				t.Fatalf("original %+v %v", r, err)
			}
			if mode != "reused-name" && r.AfterInventory != r.BeforeRestart {
				t.Fatalf("charge changed %+v", r)
			}
			if mode == "ordered" || mode == "reordered" {
				if r.Proposal != "review_original_retirement_receipt" || len(r.Missing) != 0 || (r.Observed[0] == "created") != (mode == "ordered") {
					t.Fatalf("incomplete replay %+v", r)
				}
				return
			}
			if r.Proposal != "hold" {
				t.Fatalf("unexpected proposal %+v", r)
			}
			switch mode {
			case "late-registration":
				if !slices.Equal(r.Observed, []string{"create_timeout", "cancellation_requested", "registered"}) || r.IdentityConflict {
					t.Fatalf("late evidence %+v", r)
				}
			case "completion-only":
				if !slices.Equal(r.Missing, []string{"assignment_fenced", "deregistered", "absence_observed"}) {
					t.Fatalf("missing gates %+v", r)
				}
			case "reused-name":
				if r.AfterInventory.Runners != 2 || !r.IdentityConflict || r.Conflicts[0].DisplayName != r.Original.DisplayName || r.Conflicts[0].Provider == r.Original.Provider {
					t.Fatalf("ambiguous replacement %+v", r)
				}
			}
		})
	}
}

func TestLifecycleStaleAbsence(t *testing.T) {
	r := lifecycleResult{Original: lifecycleID{"request", "resource", "agent", "job", "runner"}}
	r.review([]lifecycleFact{{r.Original, "absence_observed", 1}}, 2)
	if !slices.Contains(r.Missing, "absence_observed") || len(r.Observed) != 0 {
		t.Fatalf("stale physical observation %+v", r)
	}
}
