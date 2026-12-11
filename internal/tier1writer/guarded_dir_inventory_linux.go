//go:build linux

package tier1writer

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

type GuardedDirStockInventory interface {
	gateway.GarmSource
	InventoryIdentity() string
}

type GuardedDirHostInventory func(context.Context) (admission.GuardedDirInventoryHost, error)

// GuardedDirInventoryReconciler is used only inside the activated writer. Its
// bounded observations are never accepted from provider, job or operator RPCs.
type GuardedDirInventoryReconciler struct {
	Store *admission.SQLiteStore
	Stock GuardedDirStockInventory
	Hosts map[string]GuardedDirHostInventory
}

func (c GuardedDirInventoryReconciler) Refresh(ctx context.Context) error {
	if c.Store == nil || !c.Store.ActiveTier1WriterBound() {
		return ErrUnavailable
	}
	fence, err := c.Store.BeginReconciliation(ctx)
	if err != nil {
		return err
	}
	return c.refresh(ctx, fence)
}

func (c GuardedDirInventoryReconciler) refresh(ctx context.Context, fence admission.Fence) error {
	hold := func(reason string) error {
		if ctx.Err() == nil {
			_ = c.Store.RecordGuardedInventoryHold(ctx, fence, reason)
		}
		return admission.ErrReconciliation
	}
	state, err := c.Store.Snapshot(ctx)
	if err != nil {
		return err
	}
	if c.Stock == nil || len(c.Hosts) != len(state.Config.Hosts) || len(c.Hosts) == 0 {
		return hold(admission.GuardedInventorySourceMissing)
	}
	collect, cancel := context.WithTimeout(ctx, min(state.Config.MaxObservationAge, 30*time.Second))
	defer cancel()
	// The earliest read controls freshness for the whole coherent snapshot.
	// Recheck activation, history and the same barrier at the commit point.
	started := time.Now().UTC()
	in := admission.GuardedDirInventory{
		StockObservedAt: started, Stock: make([]admission.GuardedDirInventoryStock, 0),
		Hosts: make([]admission.GuardedDirInventoryHost, 0, len(c.Hosts)),
	}
	stockResult := make(chan []gateway.GarmInstance, 1)
	go func() {
		rows, err := c.Stock.Instances(collect)
		if err != nil {
			rows = nil
		}
		stockResult <- rows
	}()
	physicalResult := make(chan admission.GuardedDirInventoryHost, len(c.Hosts))
	for host, source := range c.Hosts {
		if _, ok := state.Config.Hosts[host]; !ok || source == nil {
			return hold(admission.GuardedInventorySourceMissing)
		}
		go func() {
			seen, err := source(collect)
			if err != nil || seen.Host != host {
				seen = admission.GuardedDirInventoryHost{}
			}
			physicalResult <- seen
		}()
	}
	select {
	case rows := <-stockResult:
		if rows == nil || len(rows) > 10000 || c.Stock.InventoryIdentity() == "" {
			return hold(admission.GuardedInventoryStockHeld)
		}
		in.StockSource = c.Stock.InventoryIdentity()
		for _, row := range rows {
			in.Stock = append(in.Stock, admission.GuardedDirInventoryStock{
				Pool: row.PoolID, Provider: row.ProviderName, Name: row.Name, RowID: row.RowID, Handle: row.ProviderID,
				PendingWithoutProvider: row.SourcePreparationPending, AgentID: row.AgentID,
			})
		}
	case <-collect.Done():
		return hold(admission.GuardedInventoryStockHeld)
	}
	for range len(c.Hosts) {
		select {
		case host := <-physicalResult:
			if host.Host == "" {
				return hold(admission.GuardedInventoryPhysicalHeld)
			}
			in.Hosts = append(in.Hosts, host)
		case <-collect.Done():
			return hold(admission.GuardedInventoryPhysicalHeld)
		}
	}
	if collect.Err() != nil {
		return hold(admission.GuardedInventoryPhysicalHeld)
	}
	if err := c.Store.CompleteGuardedDirInventory(ctx, fence, in); err != nil {
		return hold(admission.GuardedInventoryIdentityHeld)
	}
	return nil
}

// Start closes any old readiness before exposing active admission on startup.
// The writer keeps serving diagnostics while waiting for its first bounded read.
func (c GuardedDirInventoryReconciler) Start(ctx context.Context) (func(), error) {
	if c.Store == nil || !c.Store.ActiveTier1WriterBound() {
		return nil, ErrUnavailable
	}
	fence, err := c.Store.BeginReconciliation(ctx)
	if err != nil {
		return nil, err
	}
	state, err := c.Store.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	// Keep normal policy windows intact, including short configured windows.
	interval := min(state.Config.MaxObservationAge/2, 2*time.Minute)
	if interval <= 0 {
		cancel()
		return nil, admission.ErrReconciliation
	}
	go func() {
		defer close(done)
		tick := time.NewTicker(interval)
		defer tick.Stop()
		_ = c.refresh(run, fence)
		for {
			select {
			case <-run.Done():
				return
			case <-tick.C:
				_ = c.Refresh(run)
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}
