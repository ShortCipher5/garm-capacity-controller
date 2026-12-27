package admission

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

// CapacityStateView reports charged ledger resources, not physical utilization or execution permission.
// Released historical reservations are excluded. Reappearing released resources
// are charged as orphans rather than being hidden by their old reservation.
type CapacityStateView struct {
	ObservedAt      time.Time                 `json:"observed_at"`
	Source          string                    `json:"source"`
	GrantsAvailable bool                      `json:"grants_available"`
	Rows            []CapacityStateRow        `json:"rows"`
	Total           Resources                 `json:"total"`
	Unknown         *CapacityUnknownBreakdown `json:"unknown_breakdown,omitempty"`
}
type CapacityStateRow struct {
	State     string    `json:"state"`
	Resources Resources `json:"resources"`
}

// HostRunnerStates describes charged runner slots in the ledger. A hold groups
// failed and unknown charges, including disagreement with recorded inventory.
// These counts do not establish the present activity of a runner.
type HostRunnerStates struct {
	Active       int64 `json:"active"`
	Idle         int64 `json:"idle"`
	Provisioning int64 `json:"provisioning"`
	Retiring     int64 `json:"retiring"`
	Held         int64 `json:"held"`
	Reserved     int64 `json:"reserved"`
	Other        int64 `json:"other"`
}

func hostRunnerStates(snapshot SQLiteSnapshot, released map[string]bool, guardedStates map[string]string) map[string]HostRunnerStates {
	type hostRecords struct {
		reservations map[string]Reservation
		inventory    []InventoryResource
	}
	byHost := make(map[string]*hostRecords, len(snapshot.Config.Hosts))
	for host := range snapshot.Config.Hosts {
		byHost[host] = &hostRecords{reservations: make(map[string]Reservation)}
	}
	for key, reservation := range snapshot.Reservations {
		if records := byHost[reservation.Request.Host]; records != nil {
			if state, ok := guardedStates[key]; ok && reservation.State == "creating" {
				reservation.State = state
			}
			records.reservations[key] = reservation
		}
	}
	for _, resource := range snapshot.Inventory {
		if records := byHost[resource.Host]; records != nil {
			records.inventory = append(records.inventory, resource)
		}
	}
	result := make(map[string]HostRunnerStates, len(byHost))
	for host, records := range byHost {
		rows, total, _, err := capacityStates(records.reservations, records.inventory, released)
		allocated := snapshot.Allocated.Hosts[host].Runners
		if err != nil || total.Runners > allocated {
			continue
		}
		// Domain and artifact overhead have zero runner slots. The remaining
		// allocated slots are the unused grants in the same read transaction.
		counts := HostRunnerStates{Reserved: allocated - total.Runners}
		for _, row := range rows {
			n := row.Resources.Runners
			switch row.State {
			case "running":
				counts.Active += n
			case "idle":
				counts.Idle += n
			case "creating":
				counts.Provisioning += n
			case "deleting":
				counts.Retiring += n
			case "failed", "unknown", "orphan":
				counts.Held += n
			default:
				counts.Other += n
			}
		}
		result[host] = counts
	}
	return result
}

// CapacityUnknownBreakdown classifies only already charged unknown resources.
// A linked state disagreement takes precedence over an explicit unknown state;
// neither category says whether a runner is physically present.
type CapacityUnknownBreakdown struct {
	RecordedUnknown   Resources `json:"recorded_unknown"`
	StateDisagreement Resources `json:"state_disagreement"`
}

func capacityStates(reservations map[string]Reservation, inventory []InventoryResource, released map[string]bool) ([]CapacityStateRow, Resources, *CapacityUnknownBreakdown, error) {
	states := map[string]Resources{}
	linked := map[string]InventoryResource{}
	var split CapacityUnknownBreakdown
	splitValid := true
	countUnknown := func(state string, disagreement bool, size Resources) {
		if state != "unknown" {
			return
		}
		part := &split.RecordedUnknown
		if disagreement {
			part = &split.StateDisagreement
		}
		if !accumulate(part, size) {
			splitValid = false
		}
	}
	add := func(state string, resources Resources) error {
		v := states[state]
		if !accumulate(&v, resources) {
			return errors.New("capacity state overflow")
		}
		states[state] = v
		return nil
	}
	for _, r := range inventory {
		if r.ReservationKey != "" {
			old, ok := reservations[r.ReservationKey]
			_, duplicate := linked[r.ReservationKey]
			if !ok || duplicate || old.Request.Host != r.Host || old.Request.Pool != r.Pool {
				return nil, Resources{}, nil, errors.New("conflicting inventory binding")
			}
			linked[r.ReservationKey] = r
		}
	}
	for key, r := range reservations {
		if released[key] {
			continue
		}
		size, state := r.Request.Resources, r.State
		disagreement := false
		if physical, ok := linked[key]; ok {
			size.CPU = max(size.CPU, physical.Resources.CPU)
			size.RAM = max(size.RAM, physical.Resources.RAM)
			size.Disk = max(size.Disk, physical.Resources.Disk)
			// Neither record establishes that it is newer than the other.
			// Conflicting states must not conceal failure or uncertainty.
			if state != physical.State {
				state = "unknown"
				disagreement = true
			}
		}
		if err := add(state, size); err != nil {
			return nil, Resources{}, nil, err
		}
		countUnknown(state, disagreement, size)
	}
	for _, r := range inventory {
		if r.ReservationKey != "" && !released[r.ReservationKey] {
			continue
		}
		state := r.State
		if r.ReservationKey != "" {
			state = "orphan"
		}
		if err := add(state, r.Resources); err != nil {
			return nil, Resources{}, nil, err
		}
		countUnknown(state, false, r.Resources)
	}
	rows := []CapacityStateRow{}
	total := Resources{}
	for state, size := range states {
		if !accumulate(&total, size) {
			return nil, Resources{}, nil, errors.New("capacity state overflow")
		}
		rows = append(rows, CapacityStateRow{state, size})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].State < rows[j].State })
	var unknown *CapacityUnknownBreakdown
	if charged, present := states["unknown"]; present && splitValid {
		parts := split.RecordedUnknown
		if accumulate(&parts, split.StateDisagreement) && parts == charged {
			unknown = &split
		}
	}
	return rows, total, unknown, nil
}

// GroupChargeDetails describes subsets of a server group's durable runner
// charges. The entry is absent when the breakdown cannot be reconciled.
type GroupChargeDetails struct {
	UnknownRunners     int64 `json:"unknown_runners"`
	UnusedGrantRunners int64 `json:"unused_grant_runners"`
}

// GroupChargeDetails computes the breakdown from one broker snapshot and uses
// the same host grouping and charge accounting as the admission ledger.
func (s BrokerGrantState) GroupChargeDetails() map[string]GroupChargeDetails {
	type members struct {
		reservations map[string]Reservation
		inventory    []InventoryResource
		unused       Resources
		overflow     bool
	}
	index, err := indexGroups(s.Policy)
	if err != nil {
		return nil
	}
	byGroup := make(map[string]*members, len(s.Policy.Groups))
	for _, g := range s.Policy.Groups {
		m := &members{reservations: make(map[string]Reservation)}
		byGroup[g.ID] = m
	}
	owners := func(host, pool string) [2]string {
		return [2]string{index.chargeOwner(host, pool), index.subdivision[pool]}
	}
	for key, r := range s.Reservations {
		for _, id := range owners(r.Request.Host, r.Request.Pool) {
			if m := byGroup[id]; m != nil {
				m.reservations[key] = r
			}
		}
	}
	for _, r := range s.Inventory {
		for _, id := range owners(r.Host, r.Pool) {
			if m := byGroup[id]; m != nil {
				m.inventory = append(m.inventory, r)
			}
		}
	}
	for _, g := range s.Grants {
		for _, id := range owners(g.Spec.Host, g.Spec.Authority.PoolID) {
			if m := byGroup[id]; m != nil && g.State == "unused" {
				m.overflow = !accumulate(&m.unused, g.Spec.Resources) || m.overflow
			}
		}
	}
	out := make(map[string]GroupChargeDetails, len(byGroup))
	for _, g := range s.Policy.Groups {
		m := byGroup[g.ID]
		_, total, unknown, err := capacityStates(m.reservations, m.inventory, s.Released)
		want, ok := index.charged(g.ID, s.Allocated)
		if err != nil || !ok || m.overflow || !accumulate(&total, m.unused) || total != want {
			continue
		}
		details := GroupChargeDetails{UnusedGrantRunners: m.unused.Runners}
		if unknown != nil {
			details.UnknownRunners = unknown.RecordedUnknown.Runners + unknown.StateDisagreement.Runners
		}
		out[g.ID] = details
	}
	return out
}

func (s *SQLiteStore) ReadCapacityStates(ctx context.Context) (CapacityStateView, error) {
	out := CapacityStateView{Source: "charged-ledger", GrantsAvailable: true, Rows: []CapacityStateRow{}}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocations, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		out.Rows, out.Total, out.Unknown, err = capacityStates(reservations, inventory, released)
		if err != nil {
			return err
		}

		grants, err := sqliteBrokerGrants(tx)
		if err != nil {
			return err
		}
		unused := Resources{}
		for _, g := range grants {
			if g.State == "unused" {
				if !accumulate(&unused, g.Spec.Resources) {
					return ErrBrokerGrant
				}
			}
		}
		if unused.Runners > 0 {
			out.Rows = append(out.Rows, CapacityStateRow{State: "granted", Resources: unused})
			if !accumulate(&out.Total, unused) {
				return ErrBrokerGrant
			}
		}
		extra, err := supplementalCharges(tx)
		if err != nil {
			return err
		}
		lanes, err := readLanePlanningWork(tx)
		if err != nil {
			return err
		}
		for _, lane := range lanes {
			if lane.charge.ID != "" {
				extra = append(extra, OutstandingCharge{State: "reserved", Size: lane.charge.Resources})
			}
		}
		byState := map[string]Resources{}
		for _, c := range extra {
			size := byState[c.State]
			if !accumulate(&size, c.Size) || !accumulate(&out.Total, c.Size) {
				return ErrDenied
			}
			byState[c.State] = size
		}
		for state, size := range byState {
			out.Rows = append(out.Rows, CapacityStateRow{State: state, Resources: size})
		}
		sort.Slice(out.Rows, func(i, j int) bool { return out.Rows[i].State < out.Rows[j].State })
		if out.Total != allocations.Global {
			return errors.New("capacity state accounting mismatch")
		}
		out.ObservedAt = s.now().UTC()
		return nil
	})
	return out, err
}
