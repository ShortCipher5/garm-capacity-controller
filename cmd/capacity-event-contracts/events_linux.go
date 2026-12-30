package main

import (
	"slices"
	"strings"
)

// A narrow fixture protocol. Event identity is producer-local, job identity is
// scoped to a repository and run, and neither identifies a physical resource.
type job struct {
	Repository string
	Run        string
	Job        string
	Attempt    int
}

type binding struct {
	job
	Request, Registration, Incarnation string
}

type fact struct {
	binding
	Stage string
	Tick  int
}

type delivery struct {
	Source, ID string
	Version    uint16
	Received   int
	fact
}

type finding struct {
	Source, ID string
	Version    uint16
	Reason     string
}

type review struct {
	binding
	Observed   []string
	Unverified []string
}

type evidence struct {
	Attempts []review
	Review   []finding
	Replays  int
}

var promises = []string{"created", "registered", "assigned", "completed", "assignment_fenced", "retired"}

func evaluate(expected []binding, deliveries []delivery) evidence {
	type key struct{ source, id string }
	seen := map[key]delivery{}
	disputed := map[key]bool{}
	var out evidence
	for _, d := range deliveries {
		k := key{d.Source, d.ID}
		flag := func(reason string) {
			out.Review = append(out.Review, finding{d.Source, d.ID, d.Version, reason})
			disputed[k] = true
		}
		// Only stage tokens allow case and whitespace normalization. Never
		// fold opaque identities, or use transport arrival order as fact.
		d.Stage = strings.ToLower(strings.TrimSpace(d.Stage))
		if d.Version != 1 {
			flag("unsupported_version")
		}
		if old, ok := seen[k]; ok {
			if old.Version != d.Version || old.fact != d.fact {
				flag("identity_conflict")
			} else if !disputed[k] {
				out.Replays++
			}
			continue
		}
		seen[k] = d
		if d.Version != 1 {
			continue
		}
		switch {
		case d.Source == "" || d.ID == "" || d.Tick <= 0 || d.Received < d.Tick:
			flag("invalid_delivery")
		case !slices.Contains(expected, d.binding):
			flag("binding_mismatch")
		case !slices.Contains(promises, d.Stage):
			flag("unsupported_stage")
		}
	}
	// Delay applying facts until contradictory redeliveries have quarantined
	// both variants. A missing predecessor blocks downstream verification.
	for _, b := range expected {
		r := review{binding: b}
		previous := 0
		blocked := false
		for _, stage := range promises {
			tick := 0
			conflict := false
			for k, d := range seen {
				if !disputed[k] && d.binding == b && d.Stage == stage {
					if tick != 0 && tick != d.Tick {
						conflict = true
					}
					tick = max(tick, d.Tick)
				}
			}
			if tick != 0 && !conflict {
				r.Observed = append(r.Observed, stage)
			}
			if conflict || tick != 0 && tick <= previous {
				out.Review = append(out.Review, finding{Source: "fixture", ID: b.Request + "/" + stage, Version: 1, Reason: "inconsistent_history"})
			}
			blocked = blocked || conflict || tick <= previous
			if blocked {
				r.Unverified = append(r.Unverified, stage)
			}
			previous = tick
		}
		out.Attempts = append(out.Attempts, r)
	}
	return out
}
