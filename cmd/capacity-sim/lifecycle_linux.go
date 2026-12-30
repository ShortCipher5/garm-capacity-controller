package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

type lifecycleID struct {
	Request, Provider, Registration, Job, DisplayName string
}

type lifecycleFact struct {
	ID    lifecycleID
	Event string
	Epoch int64
}

type lifecycleResult struct {
	Scenario          string
	Original          lifecycleID
	Observed          []string
	Missing           []string
	IdentityConflict  bool
	Conflicts         []lifecycleID
	BeforeRestart     admission.Resources
	AfterRestart      admission.Resources
	AfterInventory    admission.Resources
	Proposal          string
	ReleaseAuthorized bool
}

func (r *lifecycleResult) review(facts []lifecycleFact, epoch int64) {
	for _, f := range facts {
		if f.ID != r.Original || f.ID.Provider == "" || f.ID.Registration == "" || f.ID.Request == "" || f.ID.Job == "" {
			r.IdentityConflict = true
			r.Conflicts = append(r.Conflicts, f.ID)
			continue
		}
		if f.Event == "absence_observed" && (epoch <= 0 || f.Epoch != epoch) {
			continue
		}
		if !slices.Contains(r.Observed, f.Event) {
			r.Observed = append(r.Observed, f.Event)
		}
	}
	for _, event := range []string{"created", "registered", "assigned", "completed", "assignment_fenced", "deregistered", "absence_observed"} {
		if !slices.Contains(r.Observed, event) {
			r.Missing = append(r.Missing, event)
		}
	}
	r.Proposal = "hold"
	if !r.IdentityConflict && len(r.Missing) == 0 {
		r.Proposal = "review_original_retirement_receipt"
	}
}

// The fake provider exposes only reads. Its exact-incarnation absence
// observation is independent of list membership and carries the new epoch.
type lifecycleProvider struct {
	mode string
	id   lifecycleID
}

func (p lifecycleProvider) collect(fence admission.Fence, req admission.Request) (admission.InventorySnapshot, []lifecycleFact) {
	view := lifecycleInventory()
	events := []string{"created", "registered", "assigned", "completed", "assignment_fenced", "deregistered"}
	switch p.mode {
	case "late-registration":
		events = []string{"create_timeout", "cancellation_requested", "registered"}
	case "completion-only":
		events = events[:4]
	}
	var facts []lifecycleFact
	for _, e := range events {
		facts = append(facts, lifecycleFact{p.id, e, 0})
	}
	switch p.mode {
	case "ordered", "reordered":
		facts = append(facts, lifecycleFact{p.id, "absence_observed", fence.Epoch})
		if p.mode == "reordered" {
			slices.Reverse(facts)
		}
	case "reused-name":
		other := p.id
		other.Provider, other.Registration = "replacement", "agent-b"
		facts = append(facts, lifecycleFact{other, "registered", 0})
		// Same display name cannot link a replacement to the old charge.
		view.Resources = append(view.Resources, admission.InventoryResource{ID: other.Provider, Host: req.Host, Pool: req.Pool, Resources: req.Resources, State: "unknown"})
	default:
		view.Resources = append(view.Resources, admission.InventoryResource{ID: p.id.Provider, Host: req.Host, Pool: req.Pool, Resources: req.Resources, State: "unknown", ReservationKey: req.Key})
	}
	return view, facts
}

func lifecycleInventory() admission.InventorySnapshot {
	return admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "synthetic", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}
}

func lifecycleRun(ctx context.Context, mode string) (lifecycleResult, error) {
	r := lifecycleResult{Scenario: mode, Original: lifecycleID{"request-a", "resource-a", "agent-a", "job-a", "runner"}}
	dir, err := os.MkdirTemp("", "synthetic-lifecycle-*")
	if err != nil {
		return r, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "study.db")
	budget := admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}
	db, err := admission.OpenSQLite(path, admission.Config{
		Global: budget, MaxObservationAge: time.Minute,
		Hosts: map[string]admission.Host{"synthetic": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"sample": {Budget: budget, Hosts: []string{"synthetic"}}},
	})
	if err != nil {
		return r, err
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	initial, err := db.BeginReconciliation(ctx)
	if err != nil {
		return r, err
	}
	if err := db.CompleteReconciliation(ctx, initial, lifecycleInventory()); err != nil {
		return r, err
	}
	req := admission.Request{Key: r.Original.Request, Host: "synthetic", Pool: "sample", Resources: admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}}
	if _, err := db.Admit(ctx, req); err != nil {
		return r, err
	}
	// Simulate losing the response after durable intent. Never send a create.
	if _, err := db.ClaimDispatch(ctx, req); err != nil {
		return r, err
	}
	if mode == "late-registration" {
		if _, err := db.CancelUndispatched(ctx, req); !errors.Is(err, admission.ErrDispatchClaimed) {
			return r, errors.New("cancellation did not protect the original")
		}
	}
	before, err := db.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	r.BeforeRestart = before.Allocated.Global
	if err := db.Close(); err != nil {
		return r, err
	}
	db, err = admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		return r, err
	}
	after, err := db.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	r.AfterRestart = after.Allocated.Global
	if r.BeforeRestart != req.Resources || r.AfterRestart != r.BeforeRestart || after.Reservations[req.Key].Request != req {
		return r, errors.New("restart changed the original")
	}
	fence, err := db.BeginReconciliation(ctx)
	if err != nil {
		return r, err
	}
	view, facts := (lifecycleProvider{mode, r.Original}).collect(fence, req)
	if err := db.CompleteReconciliation(ctx, fence, view); err != nil {
		return r, err
	}
	final, err := db.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	r.AfterInventory = final.Allocated.Global
	r.review(facts, final.Epoch)
	want := req.Resources
	if mode == "reused-name" {
		want = budget
	}
	if final.Reservations[req.Key].Request != req || r.AfterInventory != want {
		return r, errors.New("unexpected retained total")
	}
	return r, nil
}

func lifecycleStudy(w io.Writer) error {
	var results []lifecycleResult
	for _, mode := range []string{"ordered", "reordered", "completion-only", "late-registration", "reused-name"} {
		r, err := lifecycleRun(context.Background(), mode)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	return json.NewEncoder(w).Encode(struct {
		Revision string
		Cases    []lifecycleResult
	}{"synthetic-lifecycle-v1", results})
}
