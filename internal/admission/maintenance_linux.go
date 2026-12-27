package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

type MaintenanceCommand struct {
	Generation uint64    `json:"generation"`
	Operation  string    `json:"operation"`
	Action     string    `json:"action"`
	Review     string    `json:"review"`
	Hosts      []string  `json:"hosts"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
}

type MaintenanceRecord struct {
	MaintenanceCommand
	State   string                       `json:"state"`
	At      time.Time                    `json:"at"`
	Epoch   int64                        `json:"epoch"`
	Stock   int                          `json:"stock"`
	Native  int                          `json:"native"`
	Charges int                          `json:"charges"`
	Blocker string                       `json:"blocker,omitempty"`
	Tracked map[string]RecoveryEntryView `json:"tracked,omitempty"`
}

func (m MaintenanceRecord) active() bool {
	return m.State != "" && m.State != "cancelled" && m.State != "returned"
}

type MaintenanceRoute struct {
	Pool      string   `json:"pool"`
	Repo      string   `json:"repository"`
	Workflow  string   `json:"workflow"`
	Remaining []string `json:"remaining"`
}
type MaintenanceView struct {
	Generation uint64              `json:"generation"`
	Modes      map[string]string   `json:"modes"`
	Current    MaintenanceRecord   `json:"current"`
	History    []MaintenanceRecord `json:"history"`
	Routes     []MaintenanceRoute  `json:"routes"`
	Charges    []OutstandingCharge `json:"charges"`
	Preview    *MaintenanceCommand `json:"preview,omitempty"`
}

func maintenanceHistory(tx *sql.Tx, limit int) ([]MaintenanceRecord, error) {
	var history []MaintenanceRecord
	if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
		return history, e
	}
	rows, e := tx.Query("SELECT document FROM operator_journal WHERE kind='maintenance' ORDER BY seq DESC LIMIT ?", limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		var m MaintenanceRecord
		if rows.Scan(&b) != nil || json.Unmarshal(b, &m) != nil || m.State == "" || len(m.Hosts) == 0 {
			return nil, ErrDenied
		}
		if limit > 1 {
			m.Tracked = nil
		}
		history = append(history, m)
	}
	return history, rows.Err()
}
func latestMaintenance(tx *sql.Tx) (MaintenanceRecord, error) {
	h, e := maintenanceHistory(tx, 1)
	if e != nil || len(h) == 0 {
		return MaintenanceRecord{}, e
	}
	return h[0], nil
}

func maintenancePreview(v ForecastLedger, routes TeamRoutes, c MaintenanceCommand, previous string) (MaintenanceView, error) {
	out := MaintenanceView{Generation: c.Generation, Modes: map[string]string{}}
	for id, h := range v.Config.Hosts {
		out.Modes[id] = h.Mode
	}
	if len(c.Hosts) == 0 {
		return out, nil
	}
	if len(c.Hosts) > 16 || !slices.IsSorted(c.Hosts) || len(slices.Compact(slices.Clone(c.Hosts))) != len(c.Hosts) {
		return out, ErrDenied
	}
	for _, id := range c.Hosts {
		if out.Modes[id] == "" {
			return out, ErrDenied
		}
	}
	for _, r := range v.Scopes.Scopes {
		if !slices.Contains(c.Hosts, r.Host) {
			continue
		}
		workflows := routes[r.PoolID]
		if len(workflows) == 0 {
			workflows = []string{"unverified"}
		}
		for _, wf := range workflows {
			row := MaintenanceRoute{Pool: r.PoolID, Repo: r.RepositoryID, Workflow: wf}
			for _, alt := range v.Scopes.Scopes {
				if !slices.Contains(c.Hosts, alt.Host) && alt.RepositoryID == r.RepositoryID && alt.SizeProfile == r.SizeProfile && slices.Contains(routes[alt.PoolID], wf) && v.ForecastConstraint(alt, v.Charges) == "" {
					row.Remaining = append(row.Remaining, alt.Host+"/"+alt.PoolID)
				}
			}
			slices.Sort(row.Remaining)
			out.Routes = append(out.Routes, row)
			if len(out.Routes) > 512 && (c.Action == "pause" || c.Action == "preview") {
				return out, ErrDenied
			}
		}
	}
	out.Charges = slices.Clone(v.Charges)
	slices.SortFunc(out.Charges, func(a, b OutstandingCharge) int { return strings.Compare(a.Host+a.Kind+a.ID, b.Host+b.Kind+b.ID) })
	if c.Action == "preview" || c.Action == "pause" {
		if c.Start.IsZero() || !c.Start.Before(c.End) || !c.End.After(v.At) || c.End.Sub(c.Start) > 30*24*time.Hour {
			return out, ErrDenied
		}
		for _, id := range c.Hosts {
			if out.Modes[id] != "enabled" {
				return out, ErrDenied
			}
		}
		c.Action = "pause"
		c.Operation = ""
		c.Review = ""
		c.Review = fleetHash([]any{"maintenance/v1", previous, c, PolicyRevision(v.Config), v.Scopes, v.Ready, routes, out.Routes, out.Charges})
		out.Preview = &c
	}
	return out, nil
}
func (s *SQLiteStore) MaintenancePlan(ctx context.Context, actor string, c MaintenanceCommand, routes TeamRoutes) (out MaintenanceView, err error) {
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != c.Generation || !tier1RoleAuthorized(act, Tier1RoleOperator, actor) {
			return ErrDenied
		}
		m, e := latestMaintenance(tx)
		if e != nil {
			return e
		}
		if m.active() {
			c = MaintenanceCommand{Generation: auth.Generation, Hosts: m.Hosts}
		}
		var v ForecastLedger
		if e = s.forecastLedgerTx(ctx, tx, &v); e != nil {
			return e
		}
		out, e = maintenancePreview(v, routes, c, m.Operation)
		if e != nil {
			return e
		}
		out.Current = m
		out.History, e = maintenanceHistory(tx, 40)
		return e
	})
	return
}

func (m *MaintenanceRecord) collect(v ForecastLedger) {
	m.Charges = 0
	if m.Tracked == nil {
		m.Tracked = map[string]RecoveryEntryView{}
	}
	for _, c := range v.Charges {
		if !slices.Contains(m.Hosts, c.Host) {
			continue
		}
		m.Charges++
		if l := c.Lane; l != nil && l.Original != "" {
			m.Tracked[l.Original] = RecoveryEntryView{Host: c.Host, Pool: c.Pool, Request: l.RequestKey, Original: l.Original, Charge: l.StockRequest, Allocation: l.Allocation}
		}
	}
}

// Read only observations captured by this writer's completed collector. A
// missing row cannot override either a charged original or a retained receipt.
func (s *SQLiteStore) maintenanceBlocker(tx *sql.Tx, m *MaintenanceRecord, v ForecastLedger, in GuardedDirInventory, act Tier1ActivationRecord, routes TeamRoutes) string {
	_, ready, epoch, nonce, e := sqliteMetadata(tx)
	if e != nil || !ready || epoch != m.Epoch || nonce != "" || !v.Ready || len(in.Hosts) != len(v.Config.Hosts) || in.Stock == nil || !nonZeroDigest(in.StockSource) {
		return "Fresh complete inventory required"
	}
	scopes := guardedInventoryScopes(act.Spec)
	m.Stock, m.Native = 0, 0
	for _, r := range in.Stock {
		sc, ok := scopes[r.Pool]
		if !ok {
			return "Unresolved stock ownership"
		}
		if slices.Contains(m.Hosts, sc.Host) {
			m.Stock++
		}
	}
	for _, h := range in.Hosts {
		if slices.Contains(m.Hosts, h.Host) {
			for _, g := range h.Generations {
				if g.State != "retired" {
					m.Native++
				}
			}
		}
	}
	if m.Stock > 0 {
		return "Registration or pending creation remains. Await fenced retirement and stock removal. Idle can still accept work."
	}
	if m.Charges > 0 || m.Native > 0 {
		return "Outstanding charges or physical resources remain"
	}
	for _, r := range m.Tracked {
		if verifiedRecoveryRelease(tx, r) == "" {
			return "Original release receipt unavailable"
		}
	}
	for _, id := range m.Hosts {
		if s.checkHostActivation(tx, v.Config, id, ready) != nil {
			return "Host binding or current health unavailable"
		}
		if m.Action == "revalidate" || m.Action == "return" {
			approved := false
			for _, r := range v.Scopes.Scopes {
				if r.Host != id || len(routes[r.PoolID]) == 0 || r.Status != "host_disabled" || r.MaxRunners <= 0 || r.PoolLimit <= 0 || r.RepositoryLimit <= 0 {
					continue
				}
				fair := v.Fair[id]
				h := v.Config.Hosts[id]
				if !fair.Held && (h.FairUse == nil || h.FairUse.Mode != "enforce" || fair.Runtime.CoversDIR(r.PoolID, "")) {
					approved = true
				}
			}
			if !approved {
				return "Revalidate runtime authorization, policy and pressure"
			}
		}
	}
	return ""
}

func (s *SQLiteStore) ControlMaintenance(ctx context.Context, actor string, c MaintenanceCommand, routes TeamRoutes, epoch int64, in GuardedDirInventory) error {
	if !nonZeroDigest(c.Review) {
		return ErrDenied
	}
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, CallerFingerprint: actor, Generation: c.Generation, OperationID: c.Operation, OpKind: "maintenance", RequestDigest: fleetHash(c)}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		m, e := latestMaintenance(tx)
		if e != nil {
			return nil, e
		}
		var v ForecastLedger
		if e = s.forecastLedgerTx(ctx, tx, &v); e != nil {
			return nil, e
		}
		mode := ""
		if c.Action == "pause" {
			p, e := maintenancePreview(v, routes, c, m.Operation)
			if e != nil || m.active() || p.Preview == nil || p.Preview.Review != c.Review {
				return nil, ErrDenied
			}
			m = MaintenanceRecord{MaintenanceCommand: c, State: "paused"}
			m.collect(v)
			mode = "draining"
		} else {
			if !m.active() || c.Review != m.Operation {
				return nil, ErrDenied
			}
			before := "draining"
			if m.State == "maintenance" || m.State == "revalidated" {
				before = "disabled"
			}
			for _, id := range m.Hosts {
				if v.Config.Hosts[id].Mode != before {
					return nil, ErrDenied
				}
			}
			m.Action, m.Operation, m.Generation, m.Review = c.Action, c.Operation, c.Generation, c.Review
			m.collect(v)
			if c.Action == "cancel" && before == "draining" {
				m.State, m.Blocker = "cancelled", "Admission remains paused. No capacity released."
			} else {
				if epoch <= m.Epoch {
					return nil, ErrDenied
				}
				m.Epoch = epoch
				m.Blocker = s.maintenanceBlocker(tx, &m, v, in, act, routes)
				switch c.Action {
				case "drain", "verify", "handoff":
					if before != "draining" || c.Action == "handoff" && m.State != "verified" || c.Action == "verify" && m.State == "paused" {
						return nil, ErrDenied
					}
					m.State = "draining"
					if m.Blocker == "" {
						if c.Action == "verify" {
							m.State = "verified"
						}
						if c.Action == "handoff" {
							if v.At.Before(m.Start) || !v.At.Before(m.End) {
								return nil, ErrDenied
							}
							m.State, mode = "maintenance", "disabled"
						}
					}
				case "revalidate", "return":
					if before != "disabled" || c.Action == "return" && m.State != "revalidated" {
						return nil, ErrDenied
					}
					m.State = "maintenance"
					if m.Blocker == "" {
						m.State = "revalidated"
						if c.Action == "return" {
							m.State, mode = "returned", "enabled"
						}
					}
				default:
					return nil, ErrDenied
				}
			}
		}
		if mode != "" {
			for _, id := range m.Hosts {
				config, _, _, _, err := sqliteMetadata(tx)
				if err != nil {
					return nil, err
				}
				change := PolicyChange{Action: "host_mode", Revision: PolicyRevision(config), Target: id, Mode: mode, Reason: "Maintenance " + m.Action + " " + m.Operation}
				if err = s.applyReviewedChange(ctx, tx, change, true, true, &act.Spec); err != nil {
					return nil, err
				}
			}
		}
		m.At = s.now().UTC()
		_, e = appendOperator(tx, m.At, auth.Generation, c.Operation, actor, "maintenance", m.Hosts[0], m.State, m)
		return nil, e
	})
	return e
}
