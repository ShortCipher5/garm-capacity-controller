//go:build linux

package tier1writer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
)

// This model runs the production planner and persistent lane journal. The
// single-writer effect adapter is intentionally synthetic. For real SQLite,
// mTLS, owner, grant and original receipt checks see runContinuity.
type turnoverEffects struct {
	selected               laneprovision.DemandItem
	charged                laneprovision.LaneKey
	terminal               laneprovision.LaneKey
	reservations, releases int
	lost                   bool
}

func (f *turnoverEffects) Eligible(context.Context, laneprovision.LaneKey) error { return nil }
func (f *turnoverEffects) Paused(context.Context) (bool, string, error)          { return false, "", nil }
func (f *turnoverEffects) SelectDemand(context.Context, laneprovision.LaneKey) (laneprovision.DemandItem, error) {
	return f.selected, nil
}
func (f *turnoverEffects) Reserve(_ context.Context, k laneprovision.LaneKey, _ string, d laneprovision.DemandItem) (json.RawMessage, error) {
	if d.WorkflowJobID != f.selected.WorkflowJobID || d.PlannedHost != k.Host || d.GroupID != k.GroupID || f.charged.Epoch != 0 && f.charged != k {
		return nil, laneprovision.ErrHeld
	}
	if f.charged.Epoch == 0 {
		f.charged = k
		f.reservations++
	}
	if f.lost {
		f.lost = false
		return nil, errors.New("simulated lost reservation acknowledgement")
	}
	return json.Marshal(k)
}
func (f *turnoverEffects) effect(k laneprovision.LaneKey, raw json.RawMessage) (json.RawMessage, error) {
	var original laneprovision.LaneKey
	if json.Unmarshal(raw, &original) != nil || k != original || k != f.charged {
		return nil, laneprovision.ErrHeld
	}
	return raw, nil
}
func (f *turnoverEffects) Allocate(_ context.Context, k laneprovision.LaneKey, r json.RawMessage) (json.RawMessage, error) {
	return f.effect(k, r)
}
func (f *turnoverEffects) EnrollGeneration(_ context.Context, k laneprovision.LaneKey, a json.RawMessage) (json.RawMessage, error) {
	return f.effect(k, a)
}
func (f *turnoverEffects) AttachRoute(_ context.Context, k laneprovision.LaneKey, a, g json.RawMessage) (json.RawMessage, error) {
	if _, err := f.effect(k, g); err != nil {
		return nil, err
	}
	return f.effect(k, a)
}
func (f *turnoverEffects) CommissionBroker(_ context.Context, k laneprovision.LaneKey, a json.RawMessage) (json.RawMessage, error) {
	return f.effect(k, a)
}
func (f *turnoverEffects) Release(_ context.Context, k laneprovision.LaneKey, _ string) error {
	if k != f.terminal || k != f.charged {
		return laneprovision.ErrHeld
	}
	f.charged = laneprovision.LaneKey{}
	f.releases++
	return nil
}

func TestTurnoverHundredArrivals(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	fx := new(turnoverEffects)
	reopen := func() *laneprovision.Provisioner {
		p, err := laneprovision.NewProvisioner(root, fx, 3)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := reopen()
	now := time.Unix(1700000000, 0).UTC()
	budget := capacitybroker.Resources{12000, 24576, 81920, 1}
	s := capacitybroker.Snapshot{Revision: "test", Complete: true, Global: budget,
		Groups:       &capacitybroker.GroupHeadroom{ByHost: map[string]string{"s": "shared", "l": "shared"}, ByPool: map[string]string{"a": "shared", "b": "shared"}, Remaining: map[string]capacitybroker.Resources{"shared": budget}},
		Hosts:        map[string]capacitybroker.Host{"s": {Budget: capacitybroker.Resources{4000, 8192, 20480, 1}, AcceptNew: true}, "l": {Budget: budget, AcceptNew: true}},
		Repositories: map[string]capacitybroker.Repository{"A": {MaxRunners: 1, Weight: 1}, "B": {MaxRunners: 1, Weight: 2}},
		Pools: map[string]capacitybroker.Pool{
			"a": {Repository: "A", Size: capacitybroker.Resources{1000, 2048, 4096, 1}, SizeProfile: "small", Hosts: []string{"s"}, MaxRunners: 1},
			"b": {Repository: "B", Size: capacitybroker.Resources{8000, 12288, 40960, 1}, SizeProfile: "heavy", Hosts: []string{"l"}, MaxRunners: 1},
		}}
	plan := func(queue []capacitybroker.QueuedDemand) capacitybroker.JobPlan {
		t.Helper()
		s.ObservedAt = now
		result, err := capacitybroker.BuildForJobs(s, capacitybroker.Options{Now: now, MaxAge: time.Minute, MaxAssignments: 2}, queue)
		if err != nil || len(result.Assignments) > 1 {
			t.Fatalf("bad plan at %v: %+v %v", now, result, err)
		}
		return result
	}
	waits := map[string][]int{}
	started := map[string]laneprovision.LaneKey{}
	identities := map[laneprovision.LaneKey]string{}
	var completed, cancelled, observations int
	for burst := 0; burst < 10; burst++ {
		// Ten simultaneous arrivals and two duplicate observer deliveries. The
		// last request is withdrawn before admission. All waits use virtual time.
		var queue []capacitybroker.QueuedDemand
		for j := 0; j < 12; j++ {
			i := j % 10
			observations++
			id := fmt.Sprintf("run-%03d", burst*10+i)
			if slices.ContainsFunc(queue, func(q capacitybroker.QueuedDemand) bool { return q.ID == id }) {
				continue
			}
			queue = append(queue, capacitybroker.QueuedDemand{ID: id, Candidates: []string{[]string{"a", "b"}[(i+burst)%2]}, CreatedAt: now})
		}
		if len(queue) != 10 {
			t.Fatal("duplicate delivery changed demand")
		}
		queue = queue[:9]
		cancelled++
		for step := 0; len(queue) > 0; step++ {
			large := s.Hosts["l"]
			large.AcceptNew = step != 0
			s.Hosts["l"] = large
			result := plan(queue)
			if len(result.Assignments) != 1 {
				t.Fatalf("burst %d step %d stranded work", burst, step)
			}
			a := result.Assignments[0]
			if step == 0 && a.Host != "s" {
				t.Fatal("unavailable host selected")
			}
			pos := slices.IndexFunc(queue, func(q capacitybroker.QueuedDemand) bool { return q.ID == a.JobID })
			if pos < 0 || queue[pos].Candidates[0] != a.Pool {
				t.Fatal("incompatible job")
			}
			q := queue[pos]
			queue = slices.Delete(queue, pos, pos+1)
			k := laneprovision.LaneKey{Controller: "fixture", GroupID: "shared", Host: a.Host}
			var err error
			k.Epoch, err = p.NextEpoch(k)
			if err != nil {
				t.Fatal(err)
			}
			repo := s.Pools[a.Pool].Repository
			numeric := int64(1)
			if repo == "B" {
				numeric = 2
			}
			job, err := strconv.ParseInt(q.ID[len("run-"):], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			fx.selected = laneprovision.DemandItem{GroupID: k.GroupID, RepositoryNumericID: numeric, WorkflowDefinitionID: 100 + numeric, WorkflowJobID: job + 1, PlannedHost: a.Host}
			fx.lost = step == 1
			if fx.lost {
				if _, err = p.Drive(ctx, k); !errors.Is(err, laneprovision.ErrHeld) || fx.charged != k {
					t.Fatal("ambiguous reply lost charge")
				}
				p = reopen()
			}
			for range 2 {
				state, err := p.Drive(ctx, k)
				if err != nil || state.Phase != "ready" || state.Demand == nil || state.Demand.WorkflowJobID != fx.selected.WorkflowJobID {
					t.Fatal("journal lost original", err)
				}
			}
			if _, duplicate := started[q.ID]; duplicate || identities[k] != "" || fx.reservations-fx.releases != 1 {
				t.Fatal("duplicate start or overlapping charge")
			}
			started[q.ID] = k
			identities[k] = q.ID
			waits[repo] = append(waits[repo], int(now.Sub(q.CreatedAt)/time.Second))
			s.Charges = []capacitybroker.Charge{{ID: k.AllocationID(), Host: k.Host, Pool: a.Pool, Resources: a.Resources}}
			s.Groups.Remaining["shared"] = capacitybroker.Resources{}
			if step == 4 {
				cancelled++
				now = now.Add(time.Second)
			} else {
				completed++
				now = now.Add(time.Duration(5*numeric) * time.Second)
			}
			if err = p.Seal(ctx, k); !errors.Is(err, laneprovision.ErrHeld) {
				t.Fatal("missing terminal receipt accepted")
			}
			if step == 4 {
				p = reopen()
			}
			if len(plan(queue).Assignments) != 0 || fx.charged != k {
				t.Fatal("delayed retirement freed the shared slot")
			}
			if _, err = p.NextEpoch(k); !errors.Is(err, laneprovision.ErrHeld) {
				t.Fatal("unresolved epoch replaced")
			}
			fx.terminal = k
			for range 2 {
				if err = p.Seal(ctx, k); err != nil {
					t.Fatal(err)
				}
			}
			if fx.releases != len(started) || fx.reservations != fx.releases || fx.charged.Epoch != 0 || identities[fx.terminal] != q.ID {
				t.Fatal("unbalanced prefix", burst, step)
			}
			s.Charges = nil
			s.Groups.Remaining["shared"] = budget
			if step == 5 {
				p = reopen()
			}
		}
		now = now.Add(time.Hour)
		if len(plan(nil).Assignments) != 0 || fx.charged.Epoch != 0 {
			t.Fatal("quiet interval created demand")
		}
	}
	if observations != 120 || len(started) != 90 || completed != 80 || cancelled != 20 || fx.releases != 90 {
		t.Fatal("unbalanced workload")
	}
	t.Logf("model observations=%d arrivals=100 reserved=%d launched/assigned=%d completed=%d cancelled=%d retired/released=%d unresolved=0 duplicate_starts=0 max_active=1", observations, fx.reservations, len(started), completed, cancelled, fx.releases)
	for _, repo := range []string{"A", "B"} {
		w := waits[repo]
		slices.Sort(w)
		t.Logf("%s waits seconds n=%d p50=%d p95=%d max=%d", repo, len(w), w[(len(w)-1)/2], w[(95*len(w)-1)/100], w[len(w)-1])
	}
}
