package admission

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"reflect"
	"sort"
)

// BrokerPlanningCharge is an individual canonical ledger charge for advisory
// allocation. It is not a grant, enrollment proof or native execution authority.
type BrokerPlanningCharge struct {
	ID, Host, Pool string
	Resources      Resources
}

// ReadBrokerPlanningState reads policy, readiness, configuration, all charges and
// audit sequence in one coherent transaction. The returned source state remains
// authoritative for grant CAS; charges are detached advisory planning input.
// In particular, Ready proves only ledger freshness, not exclusive native access.
func (s *SQLiteStore) ReadBrokerPlanningState(ctx context.Context) (BrokerGrantState, []BrokerPlanningCharge, error) {
	var work []LanePlanningWork
	state, charges, err := s.readBrokerPlanningState(ctx, &work)
	if err != nil {
		return BrokerGrantState{}, nil, err
	}
	// A pending claim cannot transfer to a grant until its exact physical
	// owner and route have been promoted. Retain that charge in competitors'
	// grant plans as well as in the authoritative issue transaction.
	for _, w := range work {
		if _, pending := state.PendingBirthPools[w.Pool]; !pending || w.charge.ID == "" {
			continue
		}
		if !state.Allocated.addPoolCharge(state.Config, w.Host, w.Pool, w.charge.Resources) {
			return BrokerGrantState{}, nil, ErrDenied
		}
		charges = append(charges, w.charge)
	}
	return state, charges, nil
}

func (s *SQLiteStore) readBrokerPlanningState(ctx context.Context, lanes *[]LanePlanningWork) (BrokerGrantState, []BrokerPlanningCharge, error) {
	state, err := s.readBrokerGrantState(ctx, nil, true, lanes)
	if err != nil {
		return BrokerGrantState{}, nil, err
	}
	charges, err := brokerPlanningCharges(state)
	if err != nil {
		return BrokerGrantState{}, nil, err
	}
	// Compare the detached projection with the aggregate actually validated
	// in the same SQLite transaction, including grant-origin/history checks.
	total := Allocations{HostPools: map[string]map[string]Resources{}, Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	for _, c := range charges {
		if !total.addPoolCharge(state.Config, c.Host, c.Pool, c.Resources) {
			return BrokerGrantState{}, nil, errors.New("planning charge overflow")
		}
	}
	if err := addDomainOverheads(&total, state.Config, state.DomainOverheads); err != nil {
		return BrokerGrantState{}, nil, err
	}
	if err := addArtifactOverheads(&total, state.Config, state.ArtifactOverheads); err != nil {
		return BrokerGrantState{}, nil, err
	}
	for h := range state.Allocated.Hosts {
		if _, ok := total.Hosts[h]; !ok {
			total.Hosts[h] = Resources{}
		}
	}
	for p := range state.Allocated.Pools {
		if _, ok := total.Pools[p]; !ok {
			total.Pools[p] = Resources{}
		}
	}
	if !reflect.DeepEqual(total, state.Allocated) {
		return BrokerGrantState{}, nil, errors.New("transactional planning accounting mismatch")
	}
	for _, p := range state.DirPreparations {
		if !state.Allocated.addPoolCharge(state.Config, p.Host, p.Pool, p.Size) {
			return BrokerGrantState{}, nil, ErrDenied
		}
		charges = append(charges, BrokerPlanningCharge{"preparation:" + p.ID, p.Host, p.Pool, p.Size})
	}
	return state, charges, nil
}

func brokerPlanningCharges(s BrokerGrantState) ([]BrokerPlanningCharge, error) {
	expected, err := sqliteAllocations(s.Config, s.Reservations, s.Inventory, s.Released)
	if err != nil {
		return nil, err
	}
	charges := []BrokerPlanningCharge{}
	byKey := map[string]int{}
	for key, r := range s.Reservations {
		if key != r.Request.Key {
			return nil, errors.New("planning reservation identity mismatch")
		}
		if s.Released[key] {
			continue
		}
		byKey[key] = len(charges)
		charges = append(charges, BrokerPlanningCharge{"reservation:" + key, r.Request.Host, r.Request.Pool, r.Request.Resources})
	}
	for _, item := range s.Inventory {
		if index, linked := byKey[item.ReservationKey]; linked {
			charge := &charges[index]
			charge.Resources.CPU = max(charge.Resources.CPU, item.Resources.CPU)
			charge.Resources.RAM = max(charge.Resources.RAM, item.Resources.RAM)
			charge.Resources.Disk = max(charge.Resources.Disk, item.Resources.Disk)
			continue
		}
		// A reappearing resource with a released reservation stays charged in
		// full, exactly like an unlinked orphan. Never filter by observed state.
		charges = append(charges, BrokerPlanningCharge{"inventory:" + item.Host + ":" + item.ID, item.Host, item.Pool, item.Resources})
	}
	for _, grant := range s.Grants {
		if grant.State != "unused" {
			continue
		}
		// Expiry is not a release. Only the durable terminal transition removes
		// an unused grant; consumed grants are counted through reservations.
		g := grant.Spec
		charges = append(charges, BrokerPlanningCharge{"grant:" + grant.ID, g.Host, g.Authority.PoolID, g.Resources})
		if !expected.addPoolCharge(s.Config, g.Host, g.Authority.PoolID, g.Resources) {
			return nil, errors.New("planning grant overflow")
		}
	}
	actual := Allocations{HostPools: map[string]map[string]Resources{}, Hosts: map[string]Resources{}, Pools: map[string]Resources{}}
	seen := map[string]bool{}
	for _, charge := range charges {
		if seen[charge.ID] {
			return nil, errors.New("planning charge identity conflict")
		}
		seen[charge.ID] = true
		if _, ok := s.Config.Hosts[charge.Host]; !ok {
			return nil, errors.New("planning charge host unavailable")
		}
		if _, ok := s.Config.Pools[charge.Pool]; !ok {
			return nil, errors.New("planning charge pool unavailable")
		}
		if !actual.addPoolCharge(s.Config, charge.Host, charge.Pool, charge.Resources) {
			return nil, errors.New("planning charge overflow")
		}
	}
	if err := addDomainOverheads(&expected, s.Config, s.DomainOverheads); err != nil {
		return nil, err
	}
	if err := addDomainOverheads(&actual, s.Config, s.DomainOverheads); err != nil {
		return nil, err
	}
	// Canonical accounting may retain zero entries from linked resources.
	for host := range expected.Hosts {
		if _, ok := actual.Hosts[host]; !ok {
			actual.Hosts[host] = Resources{}
		}
	}
	for pool := range expected.Pools {
		if _, ok := actual.Pools[pool]; !ok {
			actual.Pools[pool] = Resources{}
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return nil, errors.New("planning charge accounting mismatch")
	}
	sort.Slice(charges, func(i, j int) bool { return charges[i].ID < charges[j].ID })
	return charges, nil
}

// LanePlanningWork binds an occupied workflow to the pool already serving it.
// A reserved lane adds its frozen resources only when choosing new lane work.
// Consumed lanes already charge their durable grant or reservation.
type LanePlanningWork struct {
	Pool          string `json:"pool"`
	Host          string `json:"host"`
	WorkflowJobID int64  `json:"workflow_job_id"`
	requestKey    string
	charge        BrokerPlanningCharge
}

func readLanePlanningWork(tx *sql.Tx) ([]LanePlanningWork, error) {
	out := []LanePlanningWork{}
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists {
		return out, err
	}
	if err = verifyDirLaneUpgrade(tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query(`SELECT r.lane_id,r.host,r.pool,r.workflow_job_id,r.request_key,r.state,COALESCE(s.cpu,0),COALESCE(s.ram,0),COALESCE(s.disk,0),COALESCE(s.runners,0)
		FROM guarded_dir_lane_reservations r LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=r.lane_id
		WHERE r.state IN ('reserved','consumed') ORDER BY r.lane_id LIMIT 10001`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var w LanePlanningWork
		var id, state string
		var size Resources
		if err := rows.Scan(&id, &w.Host, &w.Pool, &w.WorkflowJobID, &w.requestKey, &state, &size.CPU, &size.RAM, &size.Disk, &size.Runners); err != nil {
			return nil, err
		}
		if len(out) >= 10000 || !nonZeroDigest(id) || !routeUUID(w.Pool) || !validHostID(w.Host) || w.WorkflowJobID <= 0 {
			return nil, ErrDenied
		}
		if state == "reserved" {
			if size.CPU <= 0 || size.RAM <= 0 || size.Disk <= 0 || size.Runners != 1 {
				return nil, ErrDenied
			}
			w.charge = BrokerPlanningCharge{"lane:" + id, w.Host, w.Pool, size}
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ReadNewLanePlanningState(ctx context.Context) (BrokerGrantState, []BrokerPlanningCharge, []LanePlanningWork, error) {
	var work []LanePlanningWork
	state, charges, err := s.readBrokerPlanningState(ctx, &work)
	if err != nil {
		return BrokerGrantState{}, nil, nil, err
	}
	for _, w := range work {
		if c := w.charge; c.ID != "" {
			if !state.Allocated.addPoolCharge(state.Config, c.Host, c.Pool, c.Resources) {
				return BrokerGrantState{}, nil, nil, ErrDenied
			}
			charges = append(charges, c)
		}
	}
	return state, charges, work, nil
}

// ReadConcurrentDirGrantPlan permits an advisory transfer only for a
// reservation whose exact request has an attached route. A sibling awaiting
// attachment still occupies its full budget. The issue transaction rechecks
// custody and performs the only authoritative transfer.
func (s *SQLiteStore) ReadConcurrentDirGrantPlan(ctx context.Context, routes []GuardedDirRoute) (BrokerGrantState, []BrokerPlanningCharge, map[string]int64, error) {
	var work []LanePlanningWork
	state, charges, err := s.readBrokerPlanningState(ctx, &work)
	if err != nil {
		return BrokerGrantState{}, nil, nil, err
	}
	attached := make(map[string]GuardedDirRoute, len(routes))
	for _, route := range routes {
		attached[route.Allocation.RequestKey] = route
	}
	ready := map[string]int64{}
	for _, w := range work {
		if w.charge.ID == "" {
			continue
		}
		route, ok := attached[w.requestKey]
		a := route.Allocation
		_, pending := state.PendingBirthPools[w.Pool]
		if ok && !pending && a.GARMPoolID == w.Pool && a.Host == w.Host && a.RepositoryID == state.PoolProfiles[w.Pool].Repository {
			if ready[w.Pool] != 0 {
				return BrokerGrantState{}, nil, nil, ErrDenied
			}
			ready[w.Pool] = w.WorkflowJobID
			state.ReadyDirCharges = append(state.ReadyDirCharges, w.charge)
			continue
		}
		if !state.Allocated.addPoolCharge(state.Config, w.Host, w.Pool, w.charge.Resources) {
			return BrokerGrantState{}, nil, nil, ErrDenied
		}
		charges = append(charges, w.charge)
	}
	return state, charges, ready, nil
}

// WithReadyDirCharges restores every grant credit to a detached planning
// view. Reuse the frozen charge from the same revision, never the pool's
// current size or a separate read. No durable allocation changes here.
func (s BrokerGrantState) WithReadyDirCharges(ready map[string]int64, charges []BrokerPlanningCharge) (BrokerGrantState, []BrokerPlanningCharge, error) {
	if len(ready) != len(s.ReadyDirCharges) {
		return BrokerGrantState{}, nil, ErrDenied
	}
	if len(ready) == 0 {
		return s, charges, nil
	}
	a := s.Allocated
	if a.Hosts == nil || a.Pools == nil {
		return BrokerGrantState{}, nil, ErrDenied
	}
	a.Heavy = maps.Clone(a.Heavy)
	a.Hosts = maps.Clone(a.Hosts)
	a.Pools = maps.Clone(a.Pools)
	a.HostPools = maps.Clone(a.HostPools)
	for host, usage := range a.HostPools {
		a.HostPools[host] = maps.Clone(usage)
	}
	seen := map[string]bool{}
	out := make([]BrokerPlanningCharge, len(charges), len(charges)+len(ready))
	copy(out, charges)
	for _, c := range s.ReadyDirCharges {
		if ready[c.Pool] <= 0 || seen[c.Pool] || c.Resources.Runners != 1 || c.Resources.CPU <= 0 || c.Resources.RAM <= 0 || c.Resources.Disk <= 0 || !a.addPoolCharge(s.Config, c.Host, c.Pool, c.Resources) {
			return BrokerGrantState{}, nil, ErrDenied
		}
		seen[c.Pool] = true
		out = append(out, c)
	}
	s.Allocated = a
	s.ReadyDirCharges = nil
	return s, out, nil
}
