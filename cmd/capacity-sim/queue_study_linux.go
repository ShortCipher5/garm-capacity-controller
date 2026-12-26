package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	broker "github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

// The study owns a private, disposable SQLite file. Input controls only
// synthetic demand and policy. There is no caller-supplied database path,
// authority, execution plan or connection to a stock service.
type queueStudy struct {
	BuildWeight uint32 `json:"build_weight"`
	QuickWeight uint32 `json:"quick_weight"`
	ParentSlots int64  `json:"parent_slots"`
	QuickHost   string `json:"quick_host"`
	Ages        []int  `json:"ages_seconds"`
}

const (
	buildGroup   = "10000000-0000-4000-8000-000000000001"
	siblingGroup = "10000000-0000-4000-8000-000000000002"
	quickGroup   = "10000000-0000-4000-8000-000000000003"
	heavyPool    = "20000000-0000-4000-8000-000000000001"
	siblingPool  = "20000000-0000-4000-8000-000000000002"
	quickPool    = "20000000-0000-4000-8000-000000000003"
	supportPool  = "20000000-0000-4000-8000-000000000004"
)

func queueReport(in io.Reader, out io.Writer) error {
	const limit = 65536
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit {
		return errors.New("queue input exceeds 64 KiB or is unreadable")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var studies []queueStudy
	if d.Decode(&studies) != nil || d.Decode(new(any)) != io.EOF || len(studies) == 0 || len(studies) > 32 {
		return errors.New("supply 1 to 32 synthetic queue configurations")
	}
	w := csv.NewWriter(out)
	if err := w.Write([]string{"simulation", "read", "policy", "epoch", "build_weight", "quick_weight", "parent_free", "sibling_free", "quick_free", "charged_slots", "unknown_slots", "heavy_age_s", "oldest_queue_s", "heavy_rank", "quick_rank", "heavy_hold", "sibling_hold", "proposals", "max_proposed_wait_s"}); err != nil {
		return err
	}
	for i, s := range studies {
		if err := s.report(context.Background(), w, i+1); err != nil {
			return fmt.Errorf("queue %d: %w", i+1, err)
		}
	}
	w.Flush()
	return w.Error()
}

func (s queueStudy) report(ctx context.Context, w *csv.Writer, index int) error {
	if s.ParentSlots < 1 || s.ParentSlots > 7 || s.QuickHost != "" && s.QuickHost != "large" && s.QuickHost != "small" || len(s.Ages) == 0 || len(s.Ages) > 60 {
		return errors.New("use 1–7 parent slots, an optional large or small quick host and 1–60 decision ages")
	}
	for _, age := range s.Ages {
		if age < 60 || age > 14400 {
			return errors.New("decision age must be 60–14400 seconds")
		}
	}
	dir, err := os.MkdirTemp("", "capacity-sim-queue-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "simulation.db")
	before, err := s.capture(ctx, path, true)
	if err != nil {
		return fmt.Errorf("initial capture: %w", err)
	}
	after, err := s.capture(ctx, path, false)
	if err != nil {
		return fmt.Errorf("reopened capture: %w", err)
	}
	// A single planner instant for both reads and every alternative arrival
	// history. A new age does not reuse any proposals from a previous row.
	now := time.Now().UTC()
	if err := before.write(w, index, "initial", s.Ages, now); err != nil {
		return err
	}
	return after.write(w, index, "reopened", s.Ages, now)
}

func queueUnit() admission.Resources {
	return admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}
}

func (s queueStudy) fleet() (admission.Config, admission.BrokerPolicy, map[string]brokerinput.LedgerProfile) {
	unit := queueUnit()
	heavy := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 1}
	fleet := admission.Resources{CPU: 7000, RAM: 14336, Disk: 28672, Runners: 7}
	host := func(n int64) admission.Host {
		return admission.Host{Budget: admission.Resources{CPU: 1000 * n, RAM: 2048 * n, Disk: 4096 * n, Runners: n}, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}
	}
	cfg := admission.Config{Global: fleet, MaxObservationAge: time.Minute, Hosts: map[string]admission.Host{"large": host(4), "small": host(3)}, Pools: map[string]admission.Pool{}}
	profiles := map[string]brokerinput.LedgerProfile{}
	p := admission.BrokerPolicy{}
	for i, route := range []struct {
		pool     string
		hosts    []string
		size     admission.Resources
		priority uint32
	}{
		{heavyPool, []string{"large"}, heavy, 0}, {siblingPool, []string{"small"}, unit, 0},
		{quickPool, []string{"large"}, unit, 5}, {supportPool, []string{"small", "large"}, unit, 0},
	} {
		repo := fmt.Sprintf("30000000-0000-4000-8000-%012d", i+1)
		profiles[route.pool] = brokerinput.LedgerProfile{Repository: repo, Size: route.size}
		cfg.Pools[route.pool] = admission.Pool{Budget: fleet, Hosts: route.hosts}
		p.Repositories = append(p.Repositories, admission.BrokerRepositoryPolicy{ID: repo, Priority: route.priority, Weight: 1, MaxRunners: 7, Pools: []admission.BrokerPoolPolicy{{ID: route.pool, MaxRunners: 7}}})
	}
	group := func(id, name string, slots int64, weight uint32, pools ...string) admission.ServerGroup {
		cap := fleet
		cap.Runners = slots
		return admission.ServerGroup{ID: id, Name: name, Weight: weight, Limit: cap, Hosts: []string{"large", "small"}, Repositories: []string{}, Pools: pools}
	}
	sub := group(siblingGroup, "Sibling", 1, 0, siblingPool)
	sub.ParentID = buildGroup
	sub.Hosts = []string{"small"}
	p.Groups = []admission.ServerGroup{group(buildGroup, "Builds", s.ParentSlots, s.BuildWeight, heavyPool, siblingPool), sub, group(quickGroup, "Quick", 4, s.QuickWeight, quickPool, supportPool)}
	return cfg, p, profiles
}

// Sample each host only after the new barrier. On reopen, omit both
// physical observations to expose the ledger's treatment of unknowns.
func (s queueStudy) observe(ctx context.Context, store *admission.SQLiteStore, include bool) error {
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		return err
	}
	var inventory admission.InventorySnapshot
	for _, id := range []string{"large", "small"} {
		inventory.Hosts = append(inventory.Hosts, admission.HostObservation{Host: id, ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
	}
	if include {
		inventory.Resources = []admission.InventoryResource{{Host: "small", Pool: siblingPool, ID: "retained-sibling", Resources: queueUnit(), State: "running"}}
		if s.QuickHost != "" {
			inventory.Resources = append(inventory.Resources, admission.InventoryResource{Host: s.QuickHost, Pool: supportPool, ID: "retained-quick", Resources: queueUnit(), State: "running"})
		}
	}
	return store.CompleteReconciliation(ctx, fence, inventory)
}

type queueReading struct {
	snap  broker.Snapshot
	state admission.BrokerGrantState
}

func (s queueStudy) capture(ctx context.Context, path string, first bool) (result queueReading, err error) {
	cfg, p, profiles := s.fleet()
	initial := admission.Config{}
	if first {
		initial = cfg
	}
	store, err := admission.OpenSQLite(path, initial)
	if err != nil {
		return queueReading{}, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if first {
		if err := s.observe(ctx, store, false); err != nil {
			return queueReading{}, err
		}
		if err := store.ReplaceBrokerPolicy(ctx, p); err != nil {
			return queueReading{}, err
		}
	}
	if err := s.observe(ctx, store, first); err != nil {
		return queueReading{}, err
	}
	snap, state, err := brokerinput.Ledger(ctx, store, profiles, broker.Options{Now: time.Now(), MaxAge: time.Minute, MaxAssignments: 7})
	return queueReading{snap, state}, err
}

func (r queueReading) write(w *csv.Writer, index int, stage string, ages []int, now time.Time) error {
	groups := r.snap.Groups
	if groups == nil {
		return errors.New("group membership unavailable")
	}
	unknown := int64(0)
	for _, v := range r.state.Inventory {
		if v.State == "unknown" {
			unknown += v.Resources.Runners
		}
	}
	weights := map[string]uint32{}
	for _, g := range r.state.Policy.Groups {
		weights[g.ID] = g.Weight
	}
	for _, age := range ages {
		created := now.Add(-time.Duration(age) * time.Second)
		jobs := []broker.QueuedDemand{
			{ID: "H0", Candidates: []string{heavyPool}, CreatedAt: created},
			{ID: "H1", Candidates: []string{heavyPool}, CreatedAt: created.Add(time.Second)},
			{ID: "S", Candidates: []string{siblingPool}, CreatedAt: created.Add(-time.Second)},
		}
		for n := 60; n <= age; n += 60 {
			jobs = append(jobs, broker.QueuedDemand{ID: fmt.Sprintf("Q%03d", n/60), Candidates: []string{quickPool}, CreatedAt: created.Add(time.Duration(n) * time.Second)})
		}
		var review broker.Review
		plan, err := broker.BuildForJobs(r.snap, broker.Options{Now: now, MaxAge: time.Minute, MaxAssignments: 7, Review: &review}, jobs)
		if err != nil {
			return err
		}
		if review[heavyPool] == nil || review[quickPool] == nil || review[siblingPool] == nil {
			return errors.New("incomplete planning review")
		}
		proposed := []string{}
		maxWait := ""
		waits := map[string]time.Duration{}
		for _, job := range jobs {
			waits[job.ID] = now.Sub(job.CreatedAt)
		}
		var longest time.Duration
		for _, a := range plan.Assignments {
			proposed = append(proposed, a.JobID)
			wait, ok := waits[a.JobID]
			if !ok {
				return errors.New("planner returned an unrecognized job")
			}
			longest = max(longest, wait)
			maxWait = strconv.Itoa(int(longest / time.Second))
		}
		num := func(n int64) string { return strconv.FormatInt(n, 10) }
		if err := w.Write([]string{strconv.Itoa(index), stage, num(r.state.Policy.Revision), num(r.state.Epoch), num(int64(weights[buildGroup])), num(int64(weights[quickGroup])),
			num(groups.Remaining[buildGroup][3]), num(groups.Remaining[siblingGroup][3]), num(groups.Remaining[quickGroup][3]), num(r.state.Allocated.Global.Runners), num(unknown), strconv.Itoa(age), strconv.Itoa(age + 1),
			num(review[heavyPool].Rank), num(review[quickPool].Rank), strings.Join(review[heavyPool].Reasons, " / "), strings.Join(review[siblingPool].Reasons, " / "), strings.Join(proposed, " "), maxWait}); err != nil {
			return err
		}
	}
	return nil
}
