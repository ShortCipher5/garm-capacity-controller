package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

// Synthetic workload for the disposable TLS browser process only. Reopen
// through a read-only connection before serving the real admin API.
func fixtureArchive(root string, h *adminview.Handler) (func() error, error) {
	dir := filepath.Join(root, "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	if err := observations.Init(dir, "synthetic", 90, 2000); err != nil {
		return nil, err
	}
	a, err := observations.Open(dir, "synthetic", true)
	if err != nil {
		return nil, err
	}
	defer a.Close()
	now := time.Now().UTC().Truncate(time.Second)
	var events []observations.Event
	n := func(x int64) *int64 { return &x }
	budget := func(cpu int64) *observations.Resources {
		return &observations.Resources{CPU: n(cpu * 1000), RAM: n(cpu * 2 << 30), Disk: n(cpu * 20 << 30), Runners: n(cpu)}
	}
	repo := []string{"Koryun", "KorFlow", "Parrotific", "DocAIO", "Examples"}
	s := capacitybroker.Snapshot{Complete: true, ObservedAt: now, Revision: "demo-v3", Global: capacitybroker.Resources{16000, 32768, 327680, 16}, Hosts: map[string]capacitybroker.Host{"birch": {Budget: capacitybroker.Resources{4000, 8192, 81920, 4}, AcceptNew: true}, "atlas": {Budget: capacitybroker.Resources{12000, 24576, 245760, 12}, AcceptNew: true}}, Repositories: map[string]capacitybroker.Repository{}, Pools: map[string]capacitybroker.Pool{}}
	var queue []capacitybroker.QueuedDemand
	profiles := []string{"medium", "heavy", "small", "small", "heavy"}
	sizes := []int64{2, 4, 1, 1, 4}
	for i, name := range repo {
		cpu := sizes[i]
		s.Repositories[name] = capacitybroker.Repository{Weight: uint32(i + 1), MaxRunners: int64(2 + i)}
		s.Pools[name] = capacitybroker.Pool{Repository: name, Hosts: []string{"atlas", "birch"}, Size: capacitybroker.Resources{cpu * 1000, cpu * 2048, cpu * 20480, 1}, SizeProfile: profiles[i], MaxRunners: int64(2 + i)}
		queue = append(queue, capacitybroker.QueuedDemand{ID: name, Candidates: []string{name}, CreatedAt: now.Add(-time.Duration(300+i) * time.Second)})
	}
	var review capacitybroker.Review
	plan, err := capacitybroker.BuildForJobs(s, capacitybroker.Options{Now: now, MaxAge: time.Minute, MaxAssignments: 3, Review: &review}, queue)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 12; i++ {
		k := max(0, i-7)
		name := repo[k]
		cpu := sizes[k]
		start := now.Add(-time.Duration(15-i) * time.Hour)
		host := []string{"atlas", "birch"}[i%2]
		id := strconv.Itoa(101 + i)
		base := observations.Event{Source: "fixture", Synthetic: true, Confidence: "provider", Repository: name, Workflow: "build", JobID: id, RunID: "run-" + id, Attempt: 1, Revision: "build-v2", LogicalJob: "compile", Matrix: "linux-amd64", Profile: profiles[k], ProfileRevision: "v1", Group: "Shared builds", Server: host, Pool: name, RequestID: "runner-" + id}
		emit := func(kind string, offset int) *observations.Event {
			e := base
			e.Kind = kind
			e.EventID = fmt.Sprintf("%s-%d", id, len(events))
			e.OccurredAt = start.Add(time.Duration(offset) * time.Second)
			e.ObservedAt = now
			events = append(events, e)
			return &events[len(events)-1]
		}
		if i >= 7 {
			e := emit("decision", -75)
			e.Confidence = "controller"
			e.Server = ""
			e.RequestID = ""
			d := &observations.Decision{PolicyRevision: s.Revision, MinimumIdle: n(0), MaximumRunners: n(int64(2 + k)), Weight: n(int64(1 + k)), Fairness: "First-round rank · weighted share", WaitSeconds: n(int64(300 + k))}
			e.Decision = d
			for _, candidate := range []string{"atlas", "birch"} {
				eligible := true
				c := observations.Candidate{Server: candidate, Pool: name, Profile: profiles[k], Rank: n(review[name].Rank), Eligible: &eligible, Capacity: budget(s.Hosts[candidate].Budget[0] / 1000), Reserved: budget(0)}
				if review[name].Rank == 0 {
					c.Rank = nil
				}
				for _, x := range plan.Assignments {
					if x.JobID == name && x.Host == candidate {
						c.Selected = true
						e.Server = candidate
					} else if x.JobID != name && candidate == "atlas" {
						d.Competitors = append(d.Competitors, x.JobID+" → "+x.Host)
					}
				}
				if e.Server == "" && !c.Selected {
					c.Reasons = []string{"Compare selected work in this bounded round"}
				}
				d.Candidates = append(d.Candidates, c)
			}
			if e.Server == "" {
				emit("queued", -350)
				continue
			}
			base.Server = e.Server
		}
		wait := 90
		if i%2 == 0 && i < 7 {
			wait = 20
			emit("preparing", -595)
			emit("prepared_hit", -15)
			e := emit("prepared", -500)
			end := start.Add(-15 * time.Second)
			e.Until = &end
		} else {
			emit("prepared_miss", -70)
		}
		emit("queued", -wait)
		reserve, create := -73, -65
		if wait == 20 {
			reserve, create = -600, -580
		}
		e := emit("reserved", reserve)
		e.Resources = budget(cpu)
		e.Resources.Runners = n(1)
		emit("create_requested", create)
		emit("created", create+10)
		emit("started", create+15)
		emit("guest_ready", create+37)
		emit("registered", -12)
		emit("available", -10)
		emit("assigned", -4)
		emit("execution_started", 0)
		for j := 0; j < 11; j++ {
			emit("sample", j*12).Sample = &observations.Sample{CPUMillis: n(int64(380 + j*12 + i)), MemoryBytes: n(900 << 20), DiskBytes: n(3 << 30), Inodes: n(980), TempBytes: n(20 << 20), RXBytes: n(int64(j * 15000))}
		}
		emit("completed", 120).Result = "success"
		emit("cleanup", 122)
		emit("terminated", 130)
		emit("released", 135)
	}
	for len(events) > 0 {
		count := min(len(events), observations.MaxBatch)
		if _, err = a.Import(context.Background(), events[:count]); err != nil {
			return nil, err
		}
		events = events[count:]
	}
	reader, err := observations.Open(dir, "synthetic", false)
	if err != nil {
		return nil, err
	}
	h.SetObservations(reader)
	return reader.Close, nil
}
