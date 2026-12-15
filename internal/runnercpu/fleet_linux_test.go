package runnercpu

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

// The boundary is disposable. The quota controller, policy evaluation and
// physical scheduler are production code. No host or runner is created.
func TestRunnerFleetRecovery(t *testing.T) {
	a := weighted()
	a.Policy.HeavyCPU = 3000
	a.Policy.HeavyMax = 2
	var j journal
	f := lanes{&testBoundary{Reading: Reading{Limit: a.Ceiling / 2}}, &testBoundary{Reading: Reading{Limit: a.Ceiling / 2}}}
	now := time.Unix(2100000000, 0)
	var rows []pressurepolicy.Counter
	var active uint64
	tick := func(i int) pressurepolicy.FairStatus {
		n := uint64(i)
		zero := uint64(0)
		if i > 181 {
			lane := f[0].(*testBoundary)
			if i > 186 {
				lane = f[1].(*testBoundary)
			}
			use := min(lane.Limit, int64(3000))
			lane.Usage += use * 60000
			active += uint64(use+1000) * 6 // plus one unrelated core
		}
		c := pressurepolicy.Counter{Boot: a.Boot, Online: 12, At: now.UnixMilli(), Instant: &zero, Ticks: [8]uint64{min(n, 90)*72000 + active, 0, 0, (n-min(n, 90))*72000 - active}}
		r, err := a.cycle(now, c, f, &j, func(journal) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		c.Runtime = &r
		rows = append(rows, c)
		status := a.Policy.Evaluate(now, rows)
		now = now.Add(time.Minute)
		return status
	}
	plan := func(status pressurepolicy.FairStatus, drain bool) (int, int) {
		type R = capacitybroker.Resources
		s := capacitybroker.Snapshot{Revision: "synthetic", Complete: true, ObservedAt: now, Global: R{18000, 36864, 400000, 12}, Hosts: map[string]capacitybroker.Host{
			"dedicated": {Budget: R{4000, 8192, 128000, 4}, AcceptNew: !drain},
			"shared":    {Budget: R{12000, 24576, 240000, 6}, AcceptNew: !status.Held, HeavyCPU: a.Policy.HeavyCPU, HeavyMax: a.Policy.HeavyMax},
			"overflow":  {Budget: R{2000, 4096, 32000, 2}, AcceptNew: true},
		}, Pools: map[string]capacitybroker.Pool{}, Repositories: map[string]capacitybroker.Repository{}}
		s.Groups = &capacitybroker.GroupHeadroom{SharedHosts: map[string][]string{}, ByPool: map[string]string{}, Remaining: map[string]R{"first": s.Global, "second": s.Global}}
		for h := range s.Hosts {
			s.Groups.SharedHosts[h] = []string{"first", "second"}
		}
		for i := 0; i < 5; i++ {
			id := fmt.Sprint("repo", i)
			s.Repositories[id] = capacitybroker.Repository{Weight: uint32(1 + i%2), MaxRunners: 1}
			size := R{3000, 6144, 8192, 1}
			hosts := []string{"shared"}
			if i == 3 {
				size = R{2000, 4096, 4096, 1}
				hosts = []string{"dedicated", "shared"}
			}
			if i == 4 {
				size = R{1000, 2048, 2048, 1}
				hosts = []string{"dedicated", "overflow"}
			}
			s.Pools[id] = capacitybroker.Pool{Repository: id, Hosts: hosts, Size: size, MaxRunners: 1, Waiting: 1, OldestWaiting: now.Add(-time.Minute)}
			s.Groups.ByPool[id] = []string{"first", "second"}[i%2]
		}
		result, err := capacitybroker.Build(s, capacitybroker.Options{Now: now, MaxAge: time.Minute, MaxAssignments: 10, PreserveSoleFits: true})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, v := range result.Assignments {
			if v.Resources[0] >= 3000 {
				count++
			}
		}
		return len(result.Assignments), count
	}
	var status pressurepolicy.FairStatus
	for i := 0; i <= 180; i++ {
		status = tick(i)
		if i == 179 {
			raw, err := json.Marshal(j)
			j = journal{}
			if err != nil || json.Unmarshal(raw, &j) != nil {
				t.Fatal("governor restart")
			}
		}
	}
	if n, h := plan(status, false); n != 2 || h != 0 {
		t.Fatal(n, h, status)
	}
	if n, h := plan(status, true); n != 1 || h != 0 {
		t.Fatal(n, h, status)
	}
	status = tick(181)
	if n, h := plan(status, false); n != 4 || h != 2 {
		t.Fatal(n, h, status)
	}

	for i := 182; i <= 192; i++ {
		status = tick(i)
		r := status.Runtime
		if r == nil || !r.ValidShares() || r.Other == nil || *r.Other < 1000 || status.Held {
			t.Fatal(i, status)
		}
		if i == 186 && r.Shares[0] <= r.Shares[1] || i == 192 && r.Shares[1] <= r.Shares[0] {
			t.Fatal("idle share not reclaimed", i, r.Shares)
		}
		if i == 186 || i == 192 {
			t.Logf("minute %d · observed %v · shares %v · background %d", i, r.Usage, r.Shares, *r.Other)
		}
		if n, h := plan(status, false); n != 4 || h != 2 {
			t.Fatal(n, h)
		}
	}
}
