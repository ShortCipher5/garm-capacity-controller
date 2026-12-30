package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// MaintenanceHostLimit bounds a single verified handoff.
const MaintenanceHostLimit = 16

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
	Resources Resources `json:"resources"`
	Profile   string    `json:"profile"`
	Pool      string    `json:"pool"`
	Repo      string    `json:"repository"`
	Workflow  string    `json:"workflow"`
	Remaining []string  `json:"remaining"`
}
type MaintenanceView struct {
	Inventory  int64               `json:"inventory_epoch"`
	FleetReady bool                `json:"fleet_ready"`
	Blocked    *MaintenanceCommand `json:"blocked,omitempty"`
	AuditHead  int64               `json:"audit_head"`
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
	out := MaintenanceView{Inventory: v.InventoryEpoch, FleetReady: v.Ready, AuditHead: v.Head, Generation: c.Generation, Modes: map[string]string{}}
	for id, h := range v.Config.Hosts {
		out.Modes[id] = h.Mode
	}
	if len(c.Hosts) == 0 {
		return out, nil
	}
	if len(c.Hosts) > MaintenanceHostLimit || !slices.IsSorted(c.Hosts) || len(slices.Compact(slices.Clone(c.Hosts))) != len(c.Hosts) {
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
		// A catalog name may have been remapped since either pool was
		// commissioned. Compare the sizes captured by those enrollments.
		size := v.Profiles[r.PoolID].Resources
		if r.BirthReceipt != "" {
			size = v.birthSizes[r.PoolID]
		}
		for _, wf := range workflows {
			row := MaintenanceRoute{Resources: size, Profile: r.SizeProfile, Pool: r.PoolID, Repo: r.RepositoryID, Workflow: wf}
			for _, alt := range v.Scopes.Scopes {
				if !slices.Contains(c.Hosts, alt.Host) && alt.RepositoryID == r.RepositoryID && alt.SizeProfile == r.SizeProfile &&
					size.Runners == 1 && size.CPU > 0 && size.RAM > 0 && v.Profiles[alt.PoolID].Resources == size &&
					slices.Contains(routes[alt.PoolID], wf) && v.ForecastConstraint(alt, v.Charges) == "" {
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
		// Return impact rows without a review capability. Direct and team
		// pauses repeat this decision inside the writer transaction.
		for _, route := range out.Routes {
			if route.Workflow == "unverified" || len(route.Remaining) == 0 {
				c.Operation, c.Review = "", ""
				out.Blocked = &c
				return out, nil
			}
		}
		c.Action = "pause"
		c.Operation = ""
		c.Review = ""
		c.Review = fleetHash([]any{"maintenance/v2", v.InventoryEpoch, v.Head, previous, c, PolicyRevision(v.Config), v.Scopes, v.Ready, routes, out.Routes, out.Charges})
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
		if e = s.effectiveForecastTx(ctx, tx, &v); e != nil {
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
	if e != nil || !ready || epoch != m.Epoch || nonce != "" || !v.InventoryReady || len(in.Hosts) != len(v.Config.Hosts) || in.Stock == nil || !nonZeroDigest(in.StockSource) {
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
	if !maintenanceStockSettled(tx, act, scopes, in.StockSource) {
		return "A previously observed stock identity has no verified original release"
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
		return nil, s.maintenanceTx(ctx, tx, act, auth, actor, c, routes, epoch, in)
	})
	return e
}

func (s *SQLiteStore) maintenanceTx(ctx context.Context, tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState, actor string, c MaintenanceCommand, routes TeamRoutes, epoch int64, in GuardedDirInventory) error {
	m, e := latestMaintenance(tx)
	if e != nil {
		return e
	}
	var v ForecastLedger
	if e = s.effectiveForecastTx(ctx, tx, &v); e != nil {
		return e
	}
	mode := ""
	if c.Action == "pause" {
		p, e := maintenancePreview(v, routes, c, m.Operation)
		if e != nil || m.active() || p.Preview == nil || p.Preview.Review != c.Review {
			return ErrDenied
		}
		m = MaintenanceRecord{MaintenanceCommand: c, State: "paused"}
		m.collect(v)
		mode = "draining"
	} else {
		if !m.active() || c.Review != m.Operation {
			return ErrDenied
		}
		before := "draining"
		if m.State == "maintenance" || m.State == "revalidated" {
			before = "disabled"
		}
		for _, id := range m.Hosts {
			if v.Config.Hosts[id].Mode != before {
				return ErrDenied
			}
		}
		m.Action, m.Operation, m.Generation, m.Review = c.Action, c.Operation, c.Generation, c.Review
		m.collect(v)
		if c.Action == "cancel" && before == "draining" {
			m.State, m.Blocker = "cancelled", "Admission remains paused. No capacity released."
		} else {
			if epoch <= m.Epoch {
				return ErrDenied
			}
			m.Epoch = epoch
			m.Blocker = s.maintenanceBlocker(tx, &m, v, in, act, routes)
			switch c.Action {
			case "drain", "verify", "handoff":
				if before != "draining" || c.Action == "handoff" && m.State != "verified" || c.Action == "verify" && m.State == "paused" {
					return ErrDenied
				}
				m.State = "draining"
				if m.Blocker == "" {
					if c.Action == "verify" {
						m.State = "verified"
					}
					if c.Action == "handoff" {
						if v.At.Before(m.Start) || !v.At.Before(m.End) {
							return ErrDenied
						}
						m.State, mode = "maintenance", "disabled"
					}
				}
			case "revalidate", "return":
				if before != "disabled" || c.Action == "return" && m.State != "revalidated" {
					return ErrDenied
				}
				m.State = "maintenance"
				if m.Blocker == "" {
					m.State = "revalidated"
					if c.Action == "return" {
						m.State, mode = "returned", "enabled"
					}
				}
			default:
				return ErrDenied
			}
		}
	}
	if mode != "" {
		for _, id := range m.Hosts {
			config, _, _, _, err := sqliteMetadata(tx)
			if err != nil {
				return err
			}
			change := PolicyChange{Action: "host_mode", Revision: PolicyRevision(config), Target: id, Mode: mode, Reason: "Maintenance " + m.Action + " " + m.Operation}
			if err = s.applyReviewedChange(ctx, tx, change, true, true, &act.Spec); err != nil {
				return err
			}
		}
	}
	m.At = s.now().UTC()
	_, e = appendOperator(tx, m.At, auth.Generation, c.Operation, actor, "maintenance", m.Hosts[0], m.State, m)
	return e
}

// Keep the first observation of every identity, even during a background
// refresh or a lost maintenance response. Pending rows may predate the
// creation of a guarded origin. Disappearance cannot settle that interval.
var maintenanceStock = observationCatalog{table: "maintenance_stock", ddl: []string{
	`CREATE TABLE maintenance_stock (plan TEXT NOT NULL, source TEXT NOT NULL, instance TEXT NOT NULL, pool TEXT NOT NULL, host TEXT NOT NULL, name_digest TEXT NOT NULL, agent INTEGER NOT NULL, seq INTEGER NOT NULL REFERENCES audit(sequence), PRIMARY KEY(plan,source,instance,pool,host,name_digest,agent)) STRICT`,
}}

type stockSight struct {
	source, instance, pool, host, name string
	agent                              int64
}

func maintenancePlanID(tx *sql.Tx) (string, error) {
	var op string
	if tx.QueryRow("SELECT operation FROM operator_journal WHERE kind='maintenance' AND subject='paused' ORDER BY seq DESC LIMIT 1").Scan(&op) != nil || !nonZeroDigest(op) {
		return "", ErrDenied
	}
	return op, nil
}
func observeMaintenanceStock(tx *sql.Tx, now time.Time, scopes map[string]guardedInventoryScope, in GuardedDirInventory) error {
	m, e := latestMaintenance(tx)
	if e != nil || !m.active() {
		return e
	}
	id, e := maintenancePlanID(tx)
	if e != nil {
		return e
	}
	if _, e = maintenanceStock.check(tx, true); e != nil {
		return e
	}
	for _, r := range in.Stock {
		sc := scopes[r.Pool]
		if !slices.Contains(m.Hosts, sc.Host) {
			continue
		}
		name := evidenceDigest([]byte(r.Name))
		var recorded bool
		if e = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM maintenance_stock WHERE plan=? AND source=? AND instance=? AND pool=? AND host=? AND name_digest=? AND agent=?)", id, in.StockSource, r.RowID, r.Pool, sc.Host, name, r.AgentID).Scan(&recorded); e != nil {
			return e
		}
		if recorded {
			continue
		}
		seq, e := nativeAuditSequence(tx, "maintenance_stock_seen", id, now)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO maintenance_stock VALUES(?,?,?,?,?,?,?,?)", id, in.StockSource, r.RowID, r.Pool, sc.Host, name, r.AgentID, seq); e != nil {
			return e
		}
	}
	return nil
}
func maintenanceStockSettled(tx *sql.Tx, act Tier1ActivationRecord, scopes map[string]guardedInventoryScope, source string) bool {
	if ok, e := maintenanceStock.check(tx, false); e != nil || !ok {
		return false
	}
	id, e := maintenancePlanID(tx)
	if e != nil {
		return false
	}
	rows, e := tx.Query("SELECT source,instance,pool,host,name_digest,agent FROM maintenance_stock WHERE plan=? LIMIT ?", id, guardedInventoryLimit+1)
	if e != nil {
		return false
	}
	defer rows.Close()
	var items []stockSight
	for rows.Next() {
		var r stockSight
		if len(items) >= guardedInventoryLimit || rows.Scan(&r.source, &r.instance, &r.pool, &r.host, &r.name, &r.agent) != nil {
			return false
		}
		items = append(items, r)
	}
	if rows.Err() != nil {
		return false
	}
	for _, r := range items {
		sc, ok := scopes[r.pool]
		var key string
		if !ok || sc.Host != r.host || source != r.source || tx.QueryRow("SELECT request_key FROM guarded_dir_stock_origins WHERE stock_source=? AND stock_instance=?", r.source, r.instance).Scan(&key) != nil {
			return false
		}
		p, e := readDirProviderOriginal(tx, act, sc.Authority, key, true)
		if e != nil || p.Release == nil || p.Request.Host != r.host || p.Request.Pool != r.pool {
			return false
		}
		a := p.Original.PreStart.Allocation
		origin, e := readDirStockOrigin(tx, key, a)
		if e != nil || origin.StockSource != r.source || origin.StockInstance != r.instance || evidenceDigest([]byte(origin.Runner.Name)) != r.name || r.agent != 0 && r.agent != origin.Runner.RunnerID {
			return false
		}
		if verifiedRecoveryRelease(tx, RecoveryEntryView{Host: r.host, Pool: r.pool, Charge: key, Request: a.RequestKey, Allocation: a.Digest(), Original: p.Original.Digest()}) == "" {
			return false
		}
	}
	return true
}
