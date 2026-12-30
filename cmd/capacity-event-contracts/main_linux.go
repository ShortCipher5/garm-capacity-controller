// capacity-event-contracts compares synthetic lifecycle adapters offline.
// It has no site inputs, network clients, dispatch grants or release path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

type page struct {
	Fence    admission.Fence
	Snapshot string
	Index    int
	Total    int
	Present  []binding
}

type coverage struct {
	Epoch             int64
	Snapshot          string
	Total             int
	Received, Missing []int
	Hold              string
}

type adapter interface {
	events() []delivery
	collect(admission.Fence) []page
}

var size = admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}

func inventory(at time.Time) admission.InventorySnapshot {
	return admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "synthetic", ObservedAt: at, Healthy: true, GarmComplete: true,
		IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}
}

func reconcile(ctx context.Context, db *admission.SQLiteStore, a adapter, expected []binding) (coverage, error) {
	fence, err := db.BeginReconciliation(ctx)
	if err != nil {
		return coverage{}, err
	}
	c := coverage{Epoch: fence.Epoch}
	snapshot := inventory(time.Now())
	pages := a.collect(fence)
	if len(pages) == 0 || len(pages) > 32 {
		c.Hold = "page_count"
		return c, nil
	}
	c.Total, c.Snapshot = pages[0].Total, pages[0].Snapshot
	seen := map[binding]bool{}
	for _, p := range pages {
		switch {
		case p.Fence != fence || p.Snapshot == "" || p.Snapshot != c.Snapshot:
			c.Hold = "snapshot_mismatch"
		case p.Total != c.Total || p.Total < 1 || p.Total > 32 || p.Index < 1 || p.Index > p.Total || slices.Contains(c.Received, p.Index):
			c.Hold = "invalid_page"
		case len(p.Present) > len(expected):
			c.Hold = "entry_count"
		}
		if c.Hold != "" {
			return c, nil
		}
		c.Received = append(c.Received, p.Index)
		for _, b := range p.Present {
			if seen[b] || !slices.Contains(expected, b) {
				c.Hold = "ambiguous_entry"
				return c, nil
			}
			seen[b] = true
			snapshot.Resources = append(snapshot.Resources, admission.InventoryResource{
				ID: b.Incarnation, ReservationKey: b.Request, State: "unknown",
				Host: "synthetic", Pool: "sample", Resources: size,
			})
		}
	}
	for i := 1; i <= c.Total; i++ {
		if !slices.Contains(c.Received, i) {
			c.Missing = append(c.Missing, i)
		}
	}
	if len(c.Missing) > 0 {
		c.Hold = "missing_pages"
		return c, nil
	}
	return c, db.CompleteReconciliation(ctx, fence, snapshot)
}

type report struct {
	Fixture           string
	Revision          string
	BaselineCharged   int64
	evidence
	Inventory         coverage
	BarrierClosed     bool
	Charged           int64
	Unverified        []string
	ReleaseAuthorized bool
}

func assess(ctx context.Context, name string, expected []binding, a adapter) (report, error) {
	var r report
	dir, err := os.MkdirTemp("", "synthetic-contract-*")
	if err != nil {
		return r, err
	}
	defer os.RemoveAll(dir)
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	db, err := admission.OpenSQLite(filepath.Join(dir, "fixture.db"), admission.Config{
		Global: budget, MaxObservationAge: 5 * time.Minute,
		Hosts: map[string]admission.Host{"synthetic": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"sample": {Budget: budget, Hosts: []string{"synthetic"}}},
	})
	if err != nil {
		return r, err
	}
	defer db.Close()
	initial, err := db.BeginReconciliation(ctx)
	if err != nil {
		return r, err
	}
	if err := db.CompleteReconciliation(ctx, initial, inventory(time.Now())); err != nil {
		return r, err
	}
	for _, b := range expected {
		if _, err := db.Admit(ctx, admission.Request{Key: b.Request, Host: "synthetic", Pool: "sample", Resources: size}); err != nil {
			return r, err
		}
	}
	before, err := db.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	r.Fixture, r.Revision = name, "synthetic-event-contract-v1"
	r.BaselineCharged = before.Allocated.Global.Runners
	r.evidence = evaluate(expected, a.events())
	r.Inventory, err = reconcile(ctx, db, a, expected)
	if err != nil {
		return r, err
	}
	after, err := db.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	r.BarrierClosed, r.Charged = !after.Ready, after.Allocated.Global.Runners
	if r.BaselineCharged != int64(len(expected)) || r.Charged != r.BaselineCharged || r.BarrierClosed != (r.Inventory.Hold != "") {
		return r, errors.New("unexpected synthetic ledger state")
	}
	for i, b := range expected {
		if _, ok := after.Reservations[b.Request]; !ok {
			return r, errors.New("missing original reservation")
		}
		if r.BarrierClosed {
			continue
		}
		present := slices.ContainsFunc(after.Inventory, func(v admission.InventoryResource) bool {
			return v.ReservationKey == b.Request && v.ID == b.Incarnation
		})
		if present && slices.Contains(r.Attempts[i].Observed, "retired") {
			r.Review = append(r.Review, finding{Source: "inventory", ID: b.Request, Version: 1, Reason: "retired_but_present"})
			if !slices.Contains(r.Attempts[i].Unverified, "retired") {
				r.Attempts[i].Unverified = append(r.Attempts[i].Unverified, "retired")
			}
		}
	}
	if r.BarrierClosed {
		r.Unverified = append(r.Unverified, "inventory_coverage")
	}
	r.Unverified = append(r.Unverified, "physical_absence", "release_authority")
	return r, nil
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "This offline suite accepts no arguments.")
		os.Exit(2)
	}
	var reports []report
	for _, name := range []string{"complete", "partial", "unknown-version", "divergent", "missing-middle", "still-present"} {
		f := newFixture(name)
		r, err := assess(context.Background(), name, f.expected, f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Offline suite incomplete.", err)
			os.Exit(1)
		}
		reports = append(reports, r)
	}
	if err := json.NewEncoder(os.Stdout).Encode(reports); err != nil {
		os.Exit(1)
	}
}
