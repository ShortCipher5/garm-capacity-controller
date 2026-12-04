package capacitybroker

import "testing"

func TestPlannerRunnerCapProposalOnlyForUnambiguousQueuedCandidate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Snapshot, *[]QueuedDemand)
		want   bool
	}{
		{"runner cap only", nil, true},
		{"another job", func(s *Snapshot, jobs *[]QueuedDemand) {
			*jobs = append(*jobs, QueuedDemand{"b:2", []string{"b"}, (*jobs)[0].CreatedAt})
		}, false},
		{"another pool", func(s *Snapshot, jobs *[]QueuedDemand) {
			(*jobs)[0].Candidates = []string{"a", "b"}
		}, false},
		{"another host", func(s *Snapshot, jobs *[]QueuedDemand) {
			s.Hosts["other"] = s.Hosts["h"]
			s.Groups.ByHost["other"] = "g"
			p := s.Pools["b"]
			p.Hosts = append(p.Hosts, "other")
			s.Pools["b"] = p
		}, false},
		{"another group limit", func(s *Snapshot, _ *[]QueuedDemand) {
			s.Groups.Remaining["g"] = Resources{0, 5000, 5000, 0}
		}, false},
		{"ordinary pool limit", func(s *Snapshot, _ *[]QueuedDemand) {
			p := s.Pools["b"]
			p.MaxRunners = 0
			s.Pools["b"] = p
		}, false},
		{"warm only", func(_ *Snapshot, jobs *[]QueuedDemand) {
			*jobs = nil
		}, false},
		{"runner fits", func(s *Snapshot, _ *[]QueuedDemand) {
			s.Groups.Remaining["g"] = Resources{5000, 5000, 5000, 1}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o := jobsFixture()
			s.Charges = []Charge{{ID: "a", Host: "h", Pool: "a", Resources: s.Pools["a"].Size}}
			s.Groups = &GroupHeadroom{
				ByHost: map[string]string{"h": "g"}, ByPool: map[string]string{"a": "g", "b": "g"},
				Remaining: map[string]Resources{"g": {5000, 5000, 5000, 0}},
			}
			jobs := []QueuedDemand{{"b:1", []string{"b"}, o.Now}}
			if tc.change != nil {
				tc.change(&s, &jobs)
			}
			plan, err := BuildForJobs(s, o, jobs)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := plan.ProposedRunnerCap()
			if ok != tc.want {
				t.Fatalf("proposal %+v, present %t, want %t", got, ok, tc.want)
			}
			if ok && (len(plan.Assignments) != 0 || len(plan.RemainingJobs) != 1 ||
				got != (RunnerCapProposal{CandidateJobID: "b:1", Repository: "b", Pool: "b", Host: "h",
					Group: "g", Size: s.Pools["b"].Size})) {
				t.Fatalf("proposal changed allocation or lost identity: %+v %+v", got, plan)
			}
		})
	}
}

func TestPlannerRunnerCapProposalRespectsOtherCoverageAndFreshness(t *testing.T) {
	for _, mode := range []string{"outstanding grant", "inflight", "stale", "viable alternative"} {
		t.Run(mode, func(t *testing.T) {
			s, o := jobsFixture()
			s.Charges = []Charge{{ID: "held-a", Host: "h", Pool: "a", Resources: s.Pools["a"].Size}}
			s.Groups = &GroupHeadroom{
				ByHost: map[string]string{"h": "g"}, ByPool: map[string]string{"a": "g", "b": "g"},
				Remaining: map[string]Resources{"g": {5000, 5000, 5000, 0}},
			}
			jobs := []QueuedDemand{{"b:1", []string{"b"}, o.Now}}
			switch mode {
			case "outstanding grant", "inflight":
				p := s.Pools["b"]
				p.PendingWarm = 1
				if mode == "outstanding grant" {
					p.OutstandingGrants = 1
				} else {
					p.Inflight = 1
				}
				s.Pools["b"] = p
				s.Charges = append(s.Charges, Charge{ID: "pending-b", Host: "h", Pool: "b", Resources: p.Size})
			case "stale":
				s.ObservedAt = o.Now.Add(-2 * o.MaxAge)
			case "viable alternative":
				s.Hosts["other"] = s.Hosts["h"]
				p := s.Pools["b"]
				p.Hosts = []string{"other"}
				s.Pools["alternate"] = p
				jobs[0].Candidates = append(jobs[0].Candidates, "alternate")
			}
			plan, err := BuildForJobs(s, o, jobs)
			if _, ok := plan.ProposedRunnerCap(); ok {
				t.Fatal("published proposal despite coverage, stale snapshot, or alternate")
			}
			switch mode {
			case "stale":
				if err != ErrSnapshot {
					t.Fatalf("stale snapshot: %v", err)
				}
			case "outstanding grant":
				if err != nil || plan.CoveredByGrant["b:1"] != "b" || len(plan.Assignments) != 0 {
					t.Fatalf("grant coverage lost: %+v %v", plan, err)
				}
			case "inflight":
				if err != nil || plan.DeferredByInflight["b:1"] != "b" || len(plan.Assignments) != 0 {
					t.Fatalf("inflight deferral lost: %+v %v", plan, err)
				}
			case "viable alternative":
				if err != nil || len(plan.Assignments) != 1 || plan.Assignments[0].Pool != "alternate" ||
					plan.Assignments[0].Host != "other" || plan.Assignments[0].JobID != "b:1" {
					t.Fatalf("alternate assignment lost: %+v %v", plan, err)
				}
			}
		})
	}
}
