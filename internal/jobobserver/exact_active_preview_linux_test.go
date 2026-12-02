//go:build linux

package jobobserver

import (
	"context"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestPreviewExactActiveRejectsTerminalMissingOrAmbiguousDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		jobs []demandrepair.Job
		want bool
	}{
		{"active", []demandrepair.Job{{ID: 7, Status: "in_progress"}, {ID: 9, Status: "completed"}}, true},
		{"missing", nil, false},
		{"complete", []demandrepair.Job{{ID: 7, Status: "completed"}}, false},
		{"queued retry", []demandrepair.Job{{ID: 7, Status: "queued"}}, false},
		{"ambiguous duplicate", []demandrepair.Job{{ID: 7, Status: "in_progress"}, {ID: 7, Status: "in_progress"}}, false},
		{"transition disagreement", []demandrepair.Job{{ID: 7, Status: "in_progress"}, {ID: 7, Status: "completed"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if previewActiveCandidate(tc.jobs, 7) != tc.want {
				t.Fatal("incorrect preview eligibility")
			}
		})
	}
}

func TestPreviewExactActiveHonorsHistoricalTransitionAndNeedsExactSource(t *testing.T) {
	for _, rc := range []demandrepair.JobLifecycle{
		{JobID: 7, Status: "completed"},
		{JobID: 8, Status: "in_progress"},
		{JobID: 7, Status: "in_progress", Conclusion: "failure"},
	} {
		if previewActiveHistoryCompatible([]admission.NativeJobRecord{{Observation: rc}}, 7) {
			t.Fatal("terminal or alternate history accepted")
		}
	}
	if !previewActiveHistoryCompatible([]admission.NativeJobRecord{{Observation: demandrepair.JobLifecycle{JobID: 7, Status: "in_progress"}}}, 7) {
		t.Fatal("original active history rejected")
	}
	s := &Service{}
	err := s.withExactActivePreview(context.Background(), "fixture", 7, func(context.Context, *demandrepair.CIHealthSource, demandrepair.ExactActiveJob) error {
		t.Fatal("unconfigured preview attempted legacy fallback")
		return nil
	})
	if err != ErrConfiguration {
		t.Fatal("missing source accepted", err)
	}
}
