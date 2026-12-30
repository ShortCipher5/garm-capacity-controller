package adminview

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func queueFixture() admission.ForecastLedger {
	one := admission.Resources{CPU: 1000, RAM: 1024, Runners: 1}
	two := admission.Resources{CPU: 2000, RAM: 2048, Runners: 2}
	v := admission.ForecastLedger{
		Ready: true, Concurrent: true, At: time.Unix(1700003600, 0).UTC(),
		Config:   admission.Config{Global: admission.Resources{CPU: 4000, RAM: 4096, Runners: 4}, Hosts: map[string]admission.Host{}, Pools: map[string]admission.Pool{}},
		Profiles: map[string]admission.BrokerPoolProfile{}, Fair: map[string]admission.FairStatus{},
	}
	for _, id := range []string{"a", "b", "c"} {
		host := id
		if id == "c" {
			host = "a"
		}
		v.Config.Hosts[host] = admission.Host{Budget: two, Mode: "enabled", Healthy: true}
		v.Config.Pools[id] = admission.Pool{Budget: one, Hosts: []string{host}}
		v.Profiles[id] = admission.BrokerPoolProfile{Pool: id, Repository: id, SizeProfile: "small", Sequence: 1, Resources: one}
		v.Scopes.Scopes = append(v.Scopes.Scopes, admission.FleetScopeRow{
			FleetScopeIdentity: admission.FleetScopeIdentity{Host: host, PoolID: id, RepositoryID: id},
			Status:             "placements_enabled", SizeProfile: "small", ProfileSequence: "1", RepositoryLimit: 2, PoolLimit: 1,
		})
	}
	return v
}

func firstQueueDifference(work []replayWork, forecast, replay projectionTrace) string {
	for i, j := range work {
		f, present := forecast[j.Key]
		r, matched := replay[j.Key]
		if !present || !matched || f != r {
			return fmt.Sprintf("fixture-%02d forecast=%+v replay=%+v", i+1, f, r)
		}
	}
	return ""
}

func TestQueueDifferential(t *testing.T) {
	for _, scenario := range []string{"unrelated", "borrowed", "heavy", "unknown"} {
		v := queueFixture()
		one := v.Profiles["a"].Resources
		route := v.Scopes.Scopes[0]
		occupied := admission.OutstandingCharge{Host: "a", Pool: "c", Size: one, State: "running"}
		wantBlock := ""
		switch scenario {
		case "unrelated":
			occupied.Host, occupied.Pool = "b", "b"
		case "borrowed":
			// One slot is already charged to a. The second uses b's
			// idle normal share under a's burst ceiling.
			p := v.Profiles["c"]
			p.Repository = "a"
			v.Profiles["c"] = p
			v.Policy.Sharing = &admission.SharingPolicy{Host: "a", Shares: map[string]admission.Share{"a": {Normal: 1, Burst: 1}, "b": {Normal: 1, Lend: true}}}
		case "heavy":
			h := v.Config.Hosts["a"]
			h.FairUse = &admission.FairUse{Mode: "restrict", HeavyCPU: 1000, HeavyMax: 1}
			v.Config.Hosts["a"] = h
			wantBlock = "heavy runner limit"
		case "unknown":
			occupied.Pool, occupied.State = "a", "unknown"
			wantBlock = "lane occupied"
		}
		v.Charges = []admission.OutstandingCharge{occupied}
		before := investmentDigest(v)
		var jobs []predictedJob
		var work []replayWork
		for _, id := range []string{"1", "2"} {
			key := attemptID{Source: "s", Repo: "a", Job: id}
			d := durations{setup: []time.Duration{time.Second}, execution: []time.Duration{time.Minute, time.Minute, time.Minute}, retirement: []time.Duration{time.Second}}
			jobs = append(jobs, predictedJob{row: forecast{Key: key}, route: route, times: d})
			work = append(work, replayWork{Key: key, Arrival: v.At, Routes: []admission.FleetScopeRow{route}, Size: one, Setup: time.Second, Runtime: time.Minute, Retire: time.Second})
			if wantBlock != "" {
				break
			}
		}
		f, r := projectionTrace{}, projectionTrace{}
		traceQueue(t.Context(), v, reportTiming{}, jobs, false, f)
		traceInvestment(t.Context(), v, PlanningConfig{Target: 10}, work, "current", false, false, r)
		if diff := firstQueueDifference(work, f, r); diff != "" {
			t.Fatal(scenario, diff)
		}
		first := f[work[0].Key]
		if first.blocked != wantBlock || wantBlock == "" && (first.lane != "a" || first.release != 62*time.Second) || before != investmentDigest(v) {
			t.Fatalf("%s %+v", scenario, first)
		}
		if len(work) == 2 {
			if f[work[1].Key].start != 63*time.Second {
				t.Fatal("second placement")
			}
			delete(r, work[1].Key)
			if !strings.HasPrefix(firstQueueDifference(work, f, r), "fixture-02 ") {
				t.Fatal("first mismatch lost")
			}
		}
	}
}

func TestQueuePopulation(t *testing.T) {
	v := queueFixture()
	c := PlanningConfig{Currency: "USD", Monthly: map[string]int64{"a": 10000, "b": 12000}, Expires: v.At.Add(time.Hour)}
	h := &Handler{}
	h.SetForecastRoute(func(_, _, _ string, _ admission.FleetScopeRow) bool { return true })
	for _, missing := range []bool{true, false} {
		var feed reportTiming
		for i, host := range []string{"a", "a", "a", "b"} {
			j := sampleRun(fmt.Sprint(i), "private-job", time.Second, time.Minute, time.Second)
			j.Server, j.CPU, j.RAM, j.Disk = host, "1000", "1024", "0"
			if missing && host == "a" {
				if i == 0 {
					j.CompletedAt = ""
				} else {
					delete(j.Timeline, "queued_at")
				}
			}
			feed.Recorded.Jobs = append(feed.Recorded.Jobs, j)
		}
		r := investmentReport{Inputs: c, Cost: pricing(v, c)}
		jobs := h.investmentJobs(t.Context(), &r, v, feed)
		raw, err := json.Marshal(r)
		if err != nil || strings.Contains(string(raw), "private-job") || r.Cost == nil || r.Cost.Monthly != 22000 || r.Population.Considered != 4 || r.Population.Modeled != len(jobs) {
			t.Fatal("invalid summary")
		}
		if missing {
			if len(jobs) != 1 || r.Population.Omitted["arrival"] != 2 || r.Population.Omitted["execution"] != 1 || !strings.HasPrefix(r.Decision, "Defer ranking") {
				t.Fatal("missing busy lane did not suppress ranking")
			}
		} else if len(jobs) != 4 || r.Missing != 0 || r.Decision != "" {
			t.Fatal("restored evidence still omitted")
		}
	}
}

// A release peak of two simultaneous jobs exercises setup twice and
// execution and retirement once before the second job can start.
func queueBounds(t *testing.T, history ciRecordedHistory) (int64, int64, int) {
	v := queueFixture()
	route := v.Scopes.Scopes[0]
	d := comparable(recordedID(history.Jobs[0]), route, history)
	jobs := []predictedJob{
		{row: forecast{Key: attemptID{Job: "1"}}, route: route, times: d},
		{row: forecast{Key: attemptID{Job: "2"}}, route: route, times: d},
	}
	simulateQueue(t.Context(), v, reportTiming{}, jobs, false)
	simulateQueue(t.Context(), v, reportTiming{}, jobs, true)
	return jobs[1].row.Low, jobs[1].row.High, len(d.execution)
}

func queueComparison(t *testing.T, reverse bool) string {
	var table strings.Builder
	fmt.Fprintln(&table, "queue-v1 phase runs model fit width_s delta_s covered completed median_abs_s late withheld censored corrected")
	for _, phase := range []string{"setup", "execution", "retirement"} {
		for _, n := range []int{2, 3, 10, 11, 30} {
			var history ciRecordedHistory
			for i := 0; i < n; i++ {
				d := map[string]time.Duration{"setup": time.Second, "execution": time.Minute, "retirement": time.Second}
				if i == 0 {
					d[phase] += 120 * time.Second
				}
				history.Jobs = append(history.Jobs, sampleRun(fmt.Sprint(i), "j", d["setup"], d["execution"], d["retirement"]))
			}
			if reverse {
				slices.Reverse(history.Jobs)
			}
			lo, hi, _ := queueBounds(t, history)
			width := hi - lo
			for drop := -2; drop < n; drop++ {
				fit := history
				model := "before"
				if drop >= 0 {
					i := drop
					if reverse {
						i = n - i - 1
					}
					fit.Jobs = slices.Delete(slices.Clone(history.Jobs), i, i+1)
					model = fmt.Sprintf("omit-%02d", drop)
				}
				l, h, count := queueBounds(t, fit)
				if drop == -1 {
					// Deliberate regression: a ten-minute constant setup bias.
					model = "biased"
					if h > 0 {
						l, h = l+600, h+600
					}
				}
				stats, median, late, withheld := evaluateQueue(l, h, reverse)
				if n >= 3 && drop == -1 && (median < 500 || stats.Inside != 0) {
					t.Fatal("missed deliberate regression")
				}
				if n >= 3 && drop == -2 && (stats.Inside < 2 || stats.Completed != 3 || stats.Censored != 1 || stats.Corrected != 1) {
					t.Fatalf("baseline %#v", stats)
				}
				medianText := fmt.Sprint(median)
				if stats.Completed == 0 {
					medianText = "NA"
				}
				fmt.Fprintln(&table, phase, n, model, count, h-l, h-l-width, stats.Inside, stats.Completed, medianText, late, withheld, stats.Censored, stats.Corrected)
			}
		}
	}
	return table.String()
}

func evaluateQueue(lo, hi int64, reverse bool) (accuracy, float64, int, int) {
	if hi == 0 {
		return accuracy{}, 0, 0, 4
	}
	at := time.Unix(1700086400, 0).UTC()
	var v forecastView
	var feed reportTiming
	var errors []float64
	late := 0
	for i, wait := range []int64{63, 63, 183, 0} {
		j := ciRecordedJob{Source: "eval", Run: fmt.Sprint(i), Attempt: "1", Job: "j"}
		key := recordedID(j)
		v.Rows = append(v.Rows, forecast{Key: key, Low: lo, High: hi, Observed: at})
		if wait == 0 {
			feed.View.Attempts = []ciAttemptView{{Source: j.Source, Run: j.Run, Attempt: j.Attempt, Jobs: []ciJobView{{ID: j.Job, Status: "cancelled"}}}}
			continue
		}
		j.StartedAt = at.Add(time.Duration(wait) * time.Second).Format(time.RFC3339Nano)
		feed.Recorded.Jobs = append(feed.Recorded.Jobs, j)
		errors = append(errors, math.Abs(float64(lo+hi)/2-float64(wait)))
		if wait > hi {
			late++
		}
	}
	delayed := feed.Recorded.Jobs[0]
	feed.Recorded.Jobs = feed.Recorded.Jobs[1:]
	if reverse {
		slices.Reverse(v.Rows)
		slices.Reverse(feed.Recorded.Jobs)
	}
	var b forecastBook
	b.update(feed, &v, at.Add(25*time.Hour))
	feed.Recorded.Jobs = append(feed.Recorded.Jobs, delayed)
	b.update(feed, &v, at.Add(26*time.Hour))
	slices.Sort(errors)
	return *v.Accuracy[recordedID(delayed).cohort("", "")], errors[1], late, 0
}

func TestQueueComparison(t *testing.T) {
	before := queueComparison(t, false)
	if before != queueComparison(t, true) {
		t.Fatal("equivalent trace reordered the report")
	}
	t.Log("\n" + before)
}
