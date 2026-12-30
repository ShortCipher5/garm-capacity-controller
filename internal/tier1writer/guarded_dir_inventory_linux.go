//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"sync"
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
// Host readers may be registered as new scopes are enrolled without replacing
// readers already serving running allocations.
type GuardedDirInventoryReconciler struct {
	Store       *admission.SQLiteStore
	Stock       GuardedDirStockInventory
	StockSource func(context.Context) (GuardedDirStockInventory, error)

	evidence admission.ReaderEvidence
	collect  sync.Mutex
	mu       sync.RWMutex
	Hosts    map[string]GuardedDirHostInventory
}

func (c *GuardedDirInventoryReconciler) ReaderEvidence() admission.ReaderEvidence {
	if c == nil {
		return admission.ReaderEvidence{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.evidence
}
func (c *GuardedDirInventoryReconciler) RegisterHost(host string, source GuardedDirHostInventory) error {
	if c == nil || c.Store == nil || !c.Store.ActiveTier1WriterBound() || host == "" || source == nil {
		return ErrUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Hosts == nil {
		c.Hosts = make(map[string]GuardedDirHostInventory)
	}
	if existing, ok := c.Hosts[host]; ok && existing != nil {
		return ErrConflict
	}
	c.Hosts[host] = source
	return nil
}

func (c *GuardedDirInventoryReconciler) hostReaders() map[string]GuardedDirHostInventory {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]GuardedDirHostInventory, len(c.Hosts))
	for host, source := range c.Hosts {
		out[host] = source
	}
	return out
}

func (c *GuardedDirInventoryReconciler) stockReader(ctx context.Context) (GuardedDirStockInventory, error) {
	if c.StockSource != nil {
		return c.StockSource(ctx)
	}
	return c.Stock, nil
}

func (c *GuardedDirInventoryReconciler) Refresh(ctx context.Context) error {
	if c == nil || c.Store == nil || !c.Store.ActiveTier1WriterBound() {
		return ErrUnavailable
	}
	_, err := c.RefreshEpoch(ctx)
	return err
}

func (c *GuardedDirInventoryReconciler) refresh(ctx context.Context, fence admission.Fence) error {
	return c.capture(ctx, fence, nil)
}
func (c *GuardedDirInventoryReconciler) capture(ctx context.Context, fence admission.Fence, dst *admission.GuardedDirInventory) error {
	summary := admission.ReaderEvidence{Epoch: fence.Epoch, Boots: map[string]string{}, Times: map[string]time.Time{}}
	defer func() { c.mu.Lock(); c.evidence = summary; c.mu.Unlock() }()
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
	readers := c.hostReaders()
	if len(state.Config.Hosts) == 0 {
		return hold(admission.GuardedInventorySourceMissing)
	}
	for host := range state.Config.Hosts {
		if readers[host] == nil {
			return hold(admission.GuardedInventorySourceMissing)
		}
	}
	stock, err := c.stockReader(ctx)
	if err != nil || stock == nil {
		return hold(admission.GuardedInventorySourceMissing)
	}
	collect, cancel := context.WithTimeout(ctx, min(state.Config.MaxObservationAge, 30*time.Second))
	defer cancel()
	// The earliest read controls freshness for the whole coherent snapshot.
	// Recheck activation, history and the same barrier at the commit point.
	started := time.Now().UTC()
	in := admission.GuardedDirInventory{
		StockObservedAt: started, Stock: make([]admission.GuardedDirInventoryStock, 0),
		Hosts: make([]admission.GuardedDirInventoryHost, 0, len(state.Config.Hosts)),
	}
	stockResult := make(chan []gateway.GarmInstance, 1)
	go func() {
		rows, err := stock.Instances(collect)
		if err != nil {
			rows = nil
		}
		stockResult <- rows
	}()
	physicalResult := make(chan admission.GuardedDirInventoryHost, len(state.Config.Hosts))
	for host := range state.Config.Hosts {
		source := readers[host]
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
		if rows == nil || len(rows) > 10000 || stock.InventoryIdentity() == "" {
			return hold(admission.GuardedInventoryStockHeld)
		}
		summary.At = started
		in.StockSource = stock.InventoryIdentity()
		for _, row := range rows {
			in.Stock = append(in.Stock, admission.GuardedDirInventoryStock{
				Pool: row.PoolID, Provider: row.ProviderName, Name: row.Name, RowID: row.RowID, Handle: row.ProviderID,
				PendingWithoutProvider: row.SourcePreparationPending, AgentID: row.AgentID,
			})
		}
	case <-collect.Done():
		return hold(admission.GuardedInventoryStockHeld)
	}
	for range state.Config.Hosts {
		select {
		case host := <-physicalResult:
			if host.Host == "" {
				return hold(admission.GuardedInventoryPhysicalHeld)
			}
			if host.Complete() {
				summary.Boots[host.Host] = host.BootID
				summary.Times[host.Host] = host.ObservedAt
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
	summary.Complete = true
	if dst != nil {
		*dst = in
	}
	return nil
}

// Lane planning rejects observations older than one minute even when the
// ledger policy allows longer. Leave half the shorter window for collection.
func guardedInventoryInterval(maxAge time.Duration) time.Duration {
	return min(maxAge, time.Minute) / 2
}

// Start closes any old readiness before exposing active admission on startup.
// The writer keeps serving diagnostics while waiting for its first bounded read.
func (c *GuardedDirInventoryReconciler) Start(ctx context.Context) (func(), error) {
	if c == nil || c.Store == nil || !c.Store.ActiveTier1WriterBound() {
		return nil, ErrUnavailable
	}
	// A durable, validated exclusive pilot lock denies all ordinary writes.
	// Keep the original status/release service reachable across restart,
	// but never acquire a reconciliation fence while the lock is held.
	held := func(err error) bool {
		if !errors.Is(err, admission.ErrGatewaySuccessorExclusion) {
			return false
		}
		lock, release, readErr := c.Store.ReadGatewaySuccessorExclusion(ctx)
		return readErr == nil && lock != nil && release == nil
	}
	fence, err := c.Store.BeginReconciliation(ctx)
	idle := held(err)
	if err != nil && !idle {
		return nil, err
	}
	var state admission.SQLiteSnapshot
	if !idle {
		state, err = c.Store.Snapshot(ctx)
		// Acquisition may have won between the initial fence and snapshot.
		if err != nil {
			if !held(err) {
				return nil, err
			}
			idle = true
		}
	}
	if idle {
		state, err = c.Store.ReadSnapshot(ctx)
		if err != nil {
			return nil, err
		}
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	interval := guardedInventoryInterval(state.Config.MaxObservationAge)
	if interval <= 0 {
		cancel()
		return nil, admission.ErrReconciliation
	}
	if !idle {
		c.collect.Lock()
	}
	go func() {
		defer close(done)
		if !idle {
			_ = c.refresh(run, fence)
			c.collect.Unlock()
		}
		// Give readers a planning window even after a slow collection.
		// Never queue another barrier while the current one is in flight.
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-timer.C:
				if run.Err() != nil {
					return
				}
				_ = c.Refresh(run)
				timer.Reset(interval)
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

// VerifyEnrollmentHost probes the registered reader before a scope change
// can close readiness for the fleet. This identity check is never persisted
// or reused for reconciliation. The writer still requires a new barrier.
func (c *GuardedDirInventoryReconciler) VerifyEnrollmentHost(ctx context.Context, host, identity, boot string) bool {
	reader := c.hostReaders()[host]
	if reader == nil || boot == "" || identity == "" {
		return false
	}
	observed, err := reader(ctx)
	return err == nil && ctx.Err() == nil && observed.Complete() && observed.Host == host && observed.HostIdentitySHA256 == identity && observed.BootID == boot
}
