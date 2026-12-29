package adminview

import (
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestIndependentForecastAndReplayEvents(t *testing.T) {
	one := admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}
	for _, slots := range []int64{1, 2} {
		v := admission.ForecastLedger{Ready: true, Config: admission.Config{Global: admission.Resources{CPU: 2000, RAM: 2048, Runners: slots}, Hosts: map[string]admission.Host{}, Pools: map[string]admission.Pool{}}, Profiles: map[string]admission.BrokerPoolProfile{}}
		var jobs []predictedJob
		var work []replayWork
		for i, id := range []string{"a", "a", "b"} {
			v.Config.Hosts[id] = admission.Host{Budget: one, Mode: "enabled", Healthy: true}
			v.Config.Pools[id] = admission.Pool{Budget: one, Hosts: []string{id}}
			v.Profiles[id] = admission.BrokerPoolProfile{Repository: id, Resources: one}
			r := admission.FleetScopeRow{FleetScopeIdentity: admission.FleetScopeIdentity{Host: id, PoolID: id, RepositoryID: id}, Status: "placements_enabled", RepositoryLimit: 1, PoolLimit: 1}
			k := attemptID{Source: "s", Repo: id, Job: ciInt(int64(i + 1))}
			jobs = append(jobs, predictedJob{row: forecast{Key: k}, route: r, times: durations{setup: []time.Duration{time.Second}, execution: []time.Duration{time.Minute, time.Minute, time.Minute}, retirement: []time.Duration{time.Second}}})
			work = append(work, replayWork{Key: k, Arrival: time.Unix(1, 0), Routes: []admission.FleetScopeRow{r}, Size: one, Setup: time.Second, Runtime: time.Minute, Retire: time.Second})
		}
		simulateQueue(t.Context(), v, reportTiming{}, jobs, false)
		simulateQueue(t.Context(), v, reportTiming{}, jobs, true)
		x := replayInvestment(t.Context(), v, PlanningConfig{Target: 10}, work, "current", false, false)
		want := int64(1)
		if slots == 1 {
			want = 125
		}
		if x.Tails["s/b"] != want || jobs[2].row.Low != want || jobs[2].row.High != want {
			t.Fatalf("slots=%d forecast=%+v replay=%+v", slots, jobs[2].row, x)
		}
	}
}
