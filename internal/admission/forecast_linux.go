package admission

import (
	"context"
	"database/sql"
	"time"
)

// ForecastLedger is detached reporting input. No simulated completion or
// estimated preparation is written back to the source ledger.
type ForecastLedger struct {
	InventoryEpoch int64
	Head           int64
	At             time.Time
	Config         Config
	Policy         BrokerPolicy
	Scopes         FleetScopes
	Profiles       map[string]BrokerPoolProfile
	birthSizes     map[string]Resources
	Fair           map[string]FairStatus
	Charges        []OutstandingCharge
	Concurrent     bool
	InventoryReady bool
	Ready          bool
	Preparations   map[string][]time.Duration
}

func (s *SQLiteStore) ReadForecastLedger(ctx context.Context) (ForecastLedger, error) {
	var v ForecastLedger
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		return s.effectiveForecastTx(ctx, tx, &v)
	})
	return v, err
}
func (s *SQLiteStore) effectiveForecastTx(ctx context.Context, tx *sql.Tx, v *ForecastLedger) error {
	if e := s.forecastLedgerTx(ctx, tx, v); e != nil {
		return e
	}
	if !s.teamEnabled.Load() && s.trial.Load() == nil {
		return nil
	}
	next, e := s.effectiveRequestPolicy(tx, v.Policy)
	if e != nil {
		return e
	}
	v.Policy = next
	for i, row := range v.Scopes.Scopes {
		v.Scopes.Scopes[i].RepositoryLimit = (RequestCase{Scope: "repository/" + row.RepositoryID}).cap(next)
	}
	return nil
}
func (s *SQLiteStore) forecastLedgerTx(ctx context.Context, tx *sql.Tx, v *ForecastLedger) error {
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if err != nil {
		return err
	}
	v.At = s.now().UTC()
	if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(sequence),0) FROM audit").Scan(&v.Head); err != nil {
		return err
	}
	v.Concurrent = act.Spec.ConcurrentDirPools
	if v.Config, v.Ready, v.InventoryEpoch, _, err = sqliteMetadata(tx); err != nil {
		return err
	}
	hold, err := guardedInventoryHold(tx)
	if err != nil {
		return err
	}
	if v.Policy, err = sqliteBrokerPolicy(tx); err != nil {
		return err
	}
	if v.Scopes, err = fleetScopesTx(tx, act, auth, v.Policy, v.At); err != nil {
		return err
	}
	if v.Profiles, err = sqliteBrokerPoolProfiles(tx); err != nil {
		return err
	}
	// Pending lanes have sealed requirements but no active pool profile.
	// Keep these separate so forecasts cannot offer them as live capacity.
	v.birthSizes = make(map[string]Resources)
	for _, b := range act.Spec.BirthScopes {
		if _, pending := act.Spec.PendingBirthScope(b.Scope.PoolID); pending {
			v.birthSizes[b.Scope.PoolID] = b.Resources
		}
	}
	v.Fair = fairStatuses(tx, v.Config, v.At)
	view := OutstandingView{ObservedAt: v.At}
	if v.Charges, err = outstandingRows(tx, &view); err != nil {
		return err
	}
	v.setReadiness(v.Ready, hold, view.UnmatchedLanes != 0, auth.GrantsPaused)
	v.Preparations = map[string][]time.Duration{}
	exists, err := prepCatalog.check(tx, false)
	if err != nil || !exists {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.pool,a.recorded_at,b.recorded_at FROM dir_preparations p
   JOIN audit a ON a.request_key=p.id AND a.kind='dir_preparation_preparing'
   JOIN audit b ON b.request_key=p.id AND b.kind='dir_preparation_prepared' AND b.sequence>a.sequence
   ORDER BY b.sequence DESC LIMIT 512`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pool, start, end string
		if err := rows.Scan(&pool, &start, &end); err != nil {
			return err
		}
		a, e := time.Parse(time.RFC3339Nano, start)
		b, f := time.Parse(time.RFC3339Nano, end)
		if e == nil && f == nil && b.After(a) && !b.After(v.At) {
			v.Preparations[pool] = append(v.Preparations[pool], b.Sub(a))
		}
	}
	return rows.Err()
}

// ForecastConstraint evaluates a detached occupancy projection using the
// same dimensions, heavy limits, group membership and ceilings as the ledger.
func (v ForecastLedger) ForecastConstraint(route FleetScopeRow, charges []OutstandingCharge) string {
	host, pool := route.Host, route.PoolID
	profile, ok := v.Profiles[pool]
	h := v.Config.Hosts[host]
	fair := v.Fair[host]
	if !ok || !v.Ready || route.Status != "placements_enabled" || fair.Held || h.FairUse != nil && h.FairUse.Mode == "enforce" && !fair.Runtime.CoversDIR(pool, "") {
		return "no eligible host"
	}
	groups, err := indexGroups(v.Policy)
	if err != nil {
		return "group membership"
	}
	used := Allocations{Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	var repo int64
	var counts [2]int64
	ids := [2]string{groups.byPool[pool], groups.subdivision[pool]}
	for _, c := range charges {
		if c.Pool == "" {
			x := used.Hosts[c.Host]
			if !accumulate(&x, c.Size) || !accumulate(&used.Global, c.Size) {
				return "unattributed capacity"
			}
			used.Hosts[c.Host] = x
			continue
		}
		if !used.addPoolCharge(v.Config, c.Host, c.Pool, c.Size) {
			return "unattributed capacity"
		}
		if c.Size.Runners == 0 {
			continue
		}
		p, ok := v.Profiles[c.Pool]
		if !ok {
			return "unattributed capacity"
		}
		if c.Pool == pool || !v.Concurrent && c.Host == host {
			return "lane occupied"
		}
		if p.Repository == profile.Repository {
			repo += c.Size.Runners
		}
		if p.SizeProfile == profile.SizeProfile {
			for i, id := range ids {
				if id != "" && (groups.byPool[c.Pool] == id || groups.subdivision[c.Pool] == id) {
					counts[i] += c.Size.Runners
				}
			}
		}
	}
	size := profile.Resources
	if repo >= route.RepositoryLimit {
		return "repository maximum"
	}
	if used.Pools[pool].Runners >= route.PoolLimit {
		return "pool maximum"
	}
	if !used.fitsHeavy(host, h, size) {
		return "heavy runner limit"
	}
	if !groups.allows(host, pool, used, size) {
		return "group limit"
	}
	for i, id := range ids {
		if n, ok := groups.groups[id].ProfileLimits[profile.SizeProfile]; ok && counts[i] >= n {
			return "group profile limit"
		}
	}
	for _, b := range []struct {
		name        string
		used, limit Resources
	}{
		{"fleet", used.Global, v.Config.Global}, {"host", used.Hosts[host], h.Budget}, {"pool", used.Pools[pool], v.Config.Pools[pool].Budget},
	} {
		if reason := laneBudgetReason(b.name, b.used, size, b.limit); reason != "" {
			return string(reason)
		}
	}
	return ""
}

func (s *SQLiteStore) ForecastCurrent(ctx context.Context, head int64) bool {
	var current int64
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, "SELECT coalesce(max(sequence),0) FROM audit").Scan(&current)
	})
	return err == nil && current == head
}

func (v *ForecastLedger) setReadiness(complete bool, hold string, unmatched, paused bool) {
	v.InventoryReady = complete && sqliteObservationsFresh(v.Config, v.At) && hold == "" && !unmatched
	v.Ready = v.InventoryReady && !paused
}
