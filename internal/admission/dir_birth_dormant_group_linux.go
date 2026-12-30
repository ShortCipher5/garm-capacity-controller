//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

const dormantBirthAudit = "dir_prospective_dormant_group/v1"

type DormantBirthLaneEvidence struct {
	Commission         dircommission.Observation
	Pool               stockidentity.DormantObservation
	Physical           dirinventory.EmptyObservation
	PhysicalEndpoint   string
	PhysicalServerSPKI string
}

type DormantBirthGroupReceipt struct {
	StockExecutableSHA256 string                    `json:"stock_executable_sha256"`
	Version               string                    `json:"version"`
	Lineage               string                    `json:"lineage"`
	Controller            string                    `json:"controller"`
	StockSource           string                    `json:"stock_source"`
	StockObservedAt       time.Time                 `json:"stock_observed_at"`
	Policy                BrokerPolicy              `json:"policy"`
	Lanes                 []DormantBirthLaneReceipt `json:"lanes"`
	SavedRevision         int64                     `json:"saved_revision"`
	ReceiptSHA256         string                    `json:"receipt_sha256"`
}

type DormantBirthLaneReceipt struct {
	PhysicalServerSPKI     string          `json:"physical_server_spki_sha256"`
	PhysicalEndpointSHA256 string          `json:"physical_endpoint_sha256"`
	BirthScope             Tier1BirthScope `json:"birth_scope"`
	CommissionObservedAt   time.Time       `json:"commission_observed_at"`
	PoolObservedAt         time.Time       `json:"pool_observed_at"`
	PhysicalObservedAt     time.Time       `json:"physical_observed_at"`
}

func dormantTwoLanePolicy(c Config, b []Tier1BirthScope) (BrokerPolicy, error) {
	var p BrokerPolicy
	if len(c.Hosts) != 2 || len(c.Pools) != 2 || len(b) != 2 || c.Global.Runners < 1 {
		return p, ErrTier1NotActivated
	}
	a, other := b[0].Scope, b[1].Scope
	if !a.Valid() || !other.Valid() || a.Controller != other.Controller || a.GroupID != other.GroupID ||
		a.Host == other.Host || a.PoolID == other.PoolID || a.RepositoryID == other.RepositoryID ||
		a.RepositoryNumericID == other.RepositoryNumericID || a.DomainID == other.DomainID ||
		a.HostIdentitySHA256 == other.HostIdentitySHA256 {
		return p, ErrTier1NotActivated
	}
	g := ServerGroup{ID: a.GroupID, Name: "Prospective-DIR-Pilot", Hosts: []string{}, Repositories: []string{}, Pools: []string{}, Limit: Resources{Runners: 1}}
	p.Repositories = []BrokerRepositoryPolicy{}
	for _, x := range b {
		scope := x.Scope
		h, ok := c.Hosts[scope.Host]
		pool, hasPool := c.Pools[scope.PoolID]
		if !ok || h.Mode != "disabled" || !hasPool || len(pool.Hosts) != 1 || pool.Hosts[0] != scope.Host {
			return BrokerPolicy{}, ErrTier1NotActivated
		}
		g.Hosts = append(g.Hosts, scope.Host)
		g.Pools = append(g.Pools, scope.PoolID)
		p.Repositories = append(p.Repositories, BrokerRepositoryPolicy{ID: scope.RepositoryID, Weight: 1, Pools: []BrokerPoolPolicy{{ID: scope.PoolID}}})
	}
	slices.Sort(g.Hosts)
	slices.Sort(g.Pools)
	slices.SortFunc(p.Repositories, func(a, b BrokerRepositoryPolicy) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	p.Groups = []ServerGroup{g}
	return p, ValidateBrokerPolicy(p)
}

func dormantPhysicalMatches(o dirinventory.Observation, b Tier1BirthScope, now time.Time) bool {
	return o.Host == b.Scope.Host && o.HostIdentitySHA256 == b.Scope.HostIdentitySHA256 &&
		o.BootID == b.BootID && freshBirth(now, o.ObservedAt) && o.Complete() && len(o.Generations) == 0
}

// InitializeDormantBirthGroup is a new-ledger-only, no-READY policy operation.
// The two independently sealed scopes already exist. It never enables a host,
// grants capacity, commissions a native owner, or mutates stock GARM.
func (s *SQLiteStore) InitializeDormantBirthGroup(ctx context.Context, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) (DormantBirthGroupReceipt, error) {
	var r DormantBirthGroupReceipt
	if s == nil || !nonZeroDigest(s.runtimeID) || s.ActiveTier1WriterBound() || len(lanes) != 2 {
		return r, ErrTier1NotActivated
	}
	lanes = slices.Clone(lanes)
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var version int
		var kind string
		if tx.QueryRow("PRAGMA user_version").Scan(&version) != nil || version != 32 ||
			tx.QueryRow("SELECT runtime_kind FROM ledger_lineage WHERE id=1").Scan(&kind) != nil || kind != "active" {
			return ErrTier1NotActivated
		}
		c, ready, epoch, nonce, err := sqliteMetadata(tx)
		if err != nil || ready || epoch != 0 || nonce != "" {
			return ErrTier1NotActivated
		}
		prev, err := sqliteBrokerPolicy(tx)
		if err != nil || prev.Revision != 0 || len(prev.Repositories) != 0 || len(prev.Groups) != 0 {
			return ErrBrokerConflict
		}
		var old bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=?)", dormantBirthAudit).Scan(&old) != nil || old {
			return ErrTier1NotActivated
		}
		if err := dormantBirthHistoryClear(tx); err != nil {
			return err
		}
		b, err := readPreparedBirthRows(tx, s.runtimeID)
		if err != nil {
			return err
		}
		p, err := dormantTwoLanePolicy(c, b)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		r = DormantBirthGroupReceipt{Version: dormantBirthAudit, Lineage: s.runtimeID, Controller: b[0].Scope.Controller,
			StockExecutableSHA256: stock.ExecutableSHA256(), StockSource: b[0].SourceIdentity, StockObservedAt: stock.ObservedAt(), Policy: p, SavedRevision: p.Revision + 1}
		exact := managedsource.DormantScope{Pools: []string{b[0].Scope.PoolID, b[1].Scope.PoolID},
			Providers:    []string{b[0].Authority.ProviderName, b[1].Authority.ProviderName},
			Repositories: []string{b[0].Scope.RepositoryID, b[1].Scope.RepositoryID}}
		slices.Sort(exact.Pools)
		slices.Sort(exact.Providers)
		exact.Providers = slices.Compact(exact.Providers)
		slices.Sort(exact.Repositories)
		if !nonZeroDigest(r.StockExecutableSHA256) || b[0].SourceIdentity != b[1].SourceIdentity || !stock.Verified(r.StockSource, r.Controller, exact, now) {
			return ErrTier1NotActivated
		}
		physicalPins := map[string]bool{}
		physicalEndpoints := map[string]bool{}
		for _, scope := range b {
			i := slices.IndexFunc(lanes, func(x DormantBirthLaneEvidence) bool { return x.Commission.Scope().PoolID == scope.Scope.PoolID })
			if i < 0 {
				return ErrTier1NotActivated
			}
			in := lanes[i]
			pool := in.Pool.Pool()
			physical, bound := in.Physical.BoundTo(in.PhysicalEndpoint, in.PhysicalServerSPKI)
			if !bound || physicalPins[in.PhysicalServerSPKI] || physicalEndpoints[in.PhysicalEndpoint] ||
				in.PhysicalServerSPKI == b[0].CommissionerSPKI || in.PhysicalServerSPKI == b[1].CommissionerSPKI {
				return ErrTier1NotActivated
			}
			physicalPins[in.PhysicalServerSPKI], physicalEndpoints[in.PhysicalEndpoint] = true, true
			if !in.Commission.Valid() || in.Commission.Scope() != scope.Scope || in.Commission.ServerSPKI() != scope.CommissionerSPKI ||
				in.Commission.BootID() != scope.BootID || !freshBirth(now, in.Commission.ObservedAt()) ||
				pool != stock.Pool(scope.Scope.PoolID).Pool() || !freshBirth(now, pool.ObservedAt()) || !scope.matchesStock(pool) ||
				!dormantPhysicalMatches(physical, scope, now) {
				return ErrTier1NotActivated
			}
			r.Lanes = append(r.Lanes, DormantBirthLaneReceipt{
				BirthScope: scope, CommissionObservedAt: in.Commission.ObservedAt(), PoolObservedAt: pool.ObservedAt(),
				PhysicalObservedAt: physical.ObservedAt, PhysicalServerSPKI: in.PhysicalServerSPKI,
				PhysicalEndpointSHA256: evidenceDigest([]byte(in.PhysicalEndpoint)),
			})
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		r.ReceiptSHA256 = evidenceDigest(append([]byte(dormantBirthAudit+"\x00"), raw...))
		// Preserve existing repository/stock edit checks; the only special
		// permission is the first empty disabled group's membership.
		if err := checkStockRepositoryPolicyEdit(ctx, tx, prev, p, nil); err != nil {
			return err
		}
		if err := s.persistBrokerPolicyTx(tx, p); err != nil {
			return err
		}
		return sqliteAudit(tx, dormantBirthAudit, r.ReceiptSHA256, now)
	})
	if err != nil {
		return DormantBirthGroupReceipt{}, err
	}
	return r, nil
}

func dormantBirthHistoryClear(tx *sql.Tx) error {
	return requireUnusedBirthLedger(tx, false)
}

func requireUnusedBirthLedger(tx *sql.Tx, activated bool) error {
	return requireUnusedBirthLedgerExceptReviewedRenewal(tx, activated, false)
}

// The sole exception is called only after the immutable exact renewal receipt
// and single committed handover are independently validated.
func requireUnusedBirthLedgerExceptReviewedRenewal(tx *sql.Tx, activated, reviewedRenewal bool) error {
	required := []string{"host_bindings", "native_domain_bindings", "broker_pool_profiles", "reservations", "inventory", "broker_grants", "broker_grant_batches", "releases"}
	optional := []string{"tier1_active_scope_expansions", "guarded_dir_charges",
		"guarded_dir_lane_reservations", "dir_birth_native_domains", "tier1_dir_birth_promotions", "broker_grant_archives",
		"host_binding_history_exclusions", "stock_prepared_routes", "stock_scoped_prepared_routes"}
	if !activated {
		optional = append(optional, "tier1_active_activations", "tier1_writer_authority")
	} else {
		required = append(required, "dispatches", "guarded_stock_create_intents", "guarded_stock_physical_bindings", "native_retirement_intents", "tier1_active_releases", "tier1_writer_handovers")
		optional = append(optional, "tier1_birth_lane_operations", "guarded_dir_identity_events", "guarded_dir_grant_links")
	}
	for i, tables := range [][]string{required, optional} {
		for _, table := range tables {
			if table == "tier1_writer_handovers" && reviewedRenewal {
				continue
			}
			var exists bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists); err != nil || !exists && i == 0 {
				return ErrTier1NotActivated
			}
			if !exists {
				continue
			}
			// All table names above are source constants, never external data.
			var nonempty bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM " + table + ")").Scan(&nonempty); err != nil || nonempty {
				return ErrTier1NotActivated
			}
		}
	}
	return nil
}
