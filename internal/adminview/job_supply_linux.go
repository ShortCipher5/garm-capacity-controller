package adminview

import (
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

type jobSupply struct {
	RegisteredIdle *int64 `json:"registered_idle"`
	Busy           *int64 `json:"busy"`
	Creating       *int64 `json:"creating"`
	Prepared       *int64 `json:"prepared"`
	Matched        int    `json:"matched"`
	Reason         string `json:"reason"`
	Window         string `json:"window"`
}

func supplyReason(c observations.Candidate, scope string, denied bool) (string, string) {
	switch {
	case denied || slices.Contains(c.Reasons, "Workflow outside commissioned route"):
		return "Workflow route unavailable", "eligibility failure"
	case scope != "placements_enabled":
		return "Scope does not permit placement", "eligibility failure"
	case c.RegisteredIdle == nil || c.Busy == nil || c.Creating == nil:
		return "Stock supply incomplete", "data gap"
	case *c.RegisteredIdle > 0 && slices.Contains(c.Reasons, "Matched existing idle supply"):
		return "Existing idle match recorded, assignment unconfirmed", "matched"
	case *c.RegisteredIdle > 0 && c.Idle != nil && *c.Idle == 0:
		return "Registered idle supply unavailable to the planner", "eligibility failure"
	case *c.RegisteredIdle > 0:
		return "No exact idle match for this job", "eligibility failure"
	case *c.Creating > 0 || slices.Contains(c.Reasons, "Waiting for in-flight provisioning"):
		return "Provisioning has not supplied an idle runner", "provisioning delay"
	case c.Prepared != nil && *c.Prepared > 0:
		return "Preparation still requires a job and registration", "awaiting registration"
	case c.Eligible != nil && *c.Eligible:
		return "Cold placement eligible, no idle service observed", "cold demand"
	default:
		return "No idle match and no confirmed cold fit", "capacity hold"
	}
}

// Diagnose the one requested job against distinct observations on the same
// route. A gap cannot close an earlier warning. Re-reading a snapshot does
// not make the shortfall sustained.
func explainJobSupply(c observations.Candidate, scope string, denied bool, events []observations.Event, revision string, now time.Time) *jobSupply {
	reason, current := supplyReason(c, scope, denied)
	out := &jobSupply{RegisteredIdle: c.RegisteredIdle, Busy: c.Busy, Creating: c.Creating, Prepared: c.Prepared, Reason: reason, Window: "Insufficient distinct observations"}
	if current == "matched" {
		out.Matched = 1
	}
	type sample struct {
		at, until time.Time
		class     string
	}
	var samples []sample
	for _, event := range events {
		d := event.Decision
		if event.Source != "stock-lane-planner" || event.Confidence != "controller" || event.ObservedAt.After(now) || d == nil || d.PolicyRevision != revision || d.SnapshotAt == nil || d.SnapshotValidUntil == nil || d.SnapshotAt.After(event.ObservedAt) || !event.ObservedAt.Before(*d.SnapshotValidUntil) {
			continue
		}
		for _, candidate := range d.Candidates {
			if candidate.Pool == c.Pool && candidate.Server == c.Server && candidate.Group == c.Group && candidate.Profile == c.Profile {
				// Historical permission is limited to what was recorded then.
				_, class := supplyReason(candidate, "placements_enabled", false)
				samples = append(samples, sample{*d.SnapshotAt, *d.SnapshotValidUntil, class})
			}
		}
	}
	slices.SortFunc(samples, func(a, b sample) int { return a.at.Compare(b.at) })
	var since, last time.Time
	var class, warning string
	for i := 0; i < len(samples); {
		x := samples[i]
		for i++; i < len(samples) && x.at.Equal(samples[i].at); i++ {
			if x.class != samples[i].class {
				x.class = "data gap"
			}
			if samples[i].until.Before(x.until) {
				x.until = samples[i].until
			}
		}
		// A late delivery can refer to an older snapshot. Never combine
		// that decision's match with a newer, contradictory observation.
		if i == len(samples) && (x.class == "data gap" || !x.until.After(now) || current == "matched" && x.class != current) {
			out.Matched = 0
			current = "data gap"
			out.Reason = "Latest supply evidence incomplete or expired"
		}
		if x.class == "matched" || x.class == "data gap" {
			class = ""
			if x.class == "matched" && x.until.After(now) && scope == "placements_enabled" && !denied && !slices.Contains(c.Reasons, "Workflow outside commissioned route") {
				warning = ""
			}
			continue
		}
		if class != x.class || x.at.Sub(last) > 30*time.Second {
			since, class = x.at, x.class
		}
		last = x.at
		if x.at.Sub(since) >= 15*time.Second {
			warning = "Sustained " + class
		}
	}
	if len(samples) == 0 && current == "matched" {
		out.Matched = 0
		out.Reason = "No valid snapshot confirms the match"
		current = "data gap"
	}
	switch {
	case warning != "":
		out.Window = warning
		if current == "data gap" {
			out.Window += " · data gap, refresh required"
		}
	case current == "data gap":
		out.Window = "Data gap"
	case current == "matched":
		out.Window = "Fresh match"
	}
	return out
}
