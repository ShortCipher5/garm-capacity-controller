package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
)

type AlertThresholds struct {
	Queue   int64 `json:"queue_seconds"`
	Free    int64 `json:"free_percent"`
	Stage   int64 `json:"stage_seconds"`
	Growth  int64 `json:"temp_growth_mib"`
	Anomaly int   `json:"anomaly_percent"`
}
type FleetDocument struct {
	Version   int                          `json:"version"`
	Servers   map[string]Resources         `json:"server_budgets"`
	Profiles  map[string]Resources         `json:"profiles"`
	Policy    BrokerPolicy                 `json:"broker"`
	Workflows map[string]map[string]string `json:"workflow_pools"`
	Alerts    *AlertThresholds             `json:"alerts,omitempty"`
}
type FleetEdit struct {
	Impact     *ImpactPin `json:"impact,omitempty"`
	Scenario   *Scenario  `json:"scenario,omitempty"`
	Generation uint64     `json:"generation"`
	Site       string     `json:"site"`
	Revision   string     `json:"revision"`
	Operation  string     `json:"operation"`
	Previous   string     `json:"rollback_before,omitempty"`
	Document   string     `json:"document,omitempty"`
	Review     string     `json:"review,omitempty"`
}
type FleetDiff struct {
	Impact  *ImpactPin    `json:"impact,omitempty"`
	Before  FleetDocument `json:"before"`
	After   FleetDocument `json:"after"`
	Changes []string      `json:"changes"`
	Review  string        `json:"review"`
}
type FleetVersion struct {
	Operation string `json:"operation"`
	At        string `json:"at"`
	Actor     string `json:"actor"`
	Review    string `json:"review"`
}
type FleetExport struct {
	Generation  uint64         `json:"generation"`
	Site        string         `json:"site"`
	Revision    string         `json:"revision"`
	Current     FleetDocument  `json:"current"`
	History     []FleetVersion `json:"history"`
	Drift       []string       `json:"drift"`
	Unavailable []string       `json:"unavailable"`
}

func fleetHash(x any) string {
	b, _ := json.Marshal(x)
	return evidenceDigest(b)
}
func (d *FleetDocument) normalize() {
	// Keep the CAS revision in the envelope, outside the portable spec.
	p := &d.Policy
	if len(p.Groups) == 0 {
		p.Groups = nil
	}
	if p.Placement == "" {
		p.Placement = PlacementDefault
	}
	slices.SortFunc(p.Repositories, func(a, b BrokerRepositoryPolicy) int { return compareID(a.ID, b.ID) })
	for _, r := range p.Repositories {
		slices.SortFunc(r.Pools, func(a, b BrokerPoolPolicy) int { return compareID(a.ID, b.ID) })
	}
	slices.SortFunc(p.Groups, func(a, b ServerGroup) int { return compareID(a.ID, b.ID) })
	for _, g := range p.Groups {
		slices.Sort(g.Pools)
		slices.Sort(g.Hosts)
		slices.Sort(g.Repositories)
	}
	if p.Model != nil {
		slices.SortFunc(p.Model.Routes, func(a, b PlacementEstimate) int { return compareID(a.Pool+"/"+a.Host, b.Pool+"/"+b.Host) })
	}
	if p.Targets != nil {
		key := func(t QueueTarget) string { return t.Group + "/" + t.Repository + "/" + t.Workflow }
		slices.SortFunc(p.Targets.Rules, func(a, b QueueTarget) int { return compareID(key(a), key(b)) })
		for _, r := range p.Targets.Rules {
			slices.Sort(r.Reserved)
		}
	}
}
func compareID(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
func fleetChanges(a, b FleetDocument) []string {
	out := []string{}
	for _, k := range []string{"servers", "profiles"} {
		x, y := a.Servers, b.Servers
		if k == "profiles" {
			x, y = a.Profiles, b.Profiles
		}
		for id, v := range x {
			if next, ok := y[id]; !ok || next != v {
				out = append(out, k+"/"+id)
			}
		}
		for id := range y {
			if _, ok := x[id]; !ok {
				out = append(out, k+"/"+id)
			}
		}
	}
	for k, row := range map[string][2]any{"sharing": {a.Policy.Sharing, b.Policy.Sharing}, "groups": {a.Policy.Groups, b.Policy.Groups}, "repositories": {a.Policy.Repositories, b.Policy.Repositories}, "placement": {a.Policy.Placement, b.Policy.Placement}, "estimates": {a.Policy.Model, b.Policy.Model}, "targets": {a.Policy.Targets, b.Policy.Targets}, "workflows": {a.Workflows, b.Workflows}, "alerts": {a.Alerts, b.Alerts}} {
		if fleetHash(row[0]) != fleetHash(row[1]) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func fleetRecord(tx *sql.Tx, operation string) (FleetDiff, int64, error) {
	var d FleetDiff
	ok, e := operatorJournal.check(tx, false)
	if e != nil || !ok {
		return d, 0, e
	}
	var seq int64
	var raw []byte
	e = tx.QueryRow("SELECT seq,document FROM operator_journal WHERE kind='fleet_document' AND (?='' OR operation=?) ORDER BY seq DESC LIMIT 1", operation, operation).Scan(&seq, &raw)
	if e == sql.ErrNoRows {
		return d, 0, nil
	}
	if e != nil || json.Unmarshal(raw, &d) != nil || d.After.Version != 1 {
		return d, 0, ErrDenied
	}
	return d, seq, nil
}
func (s *SQLiteStore) FleetAlerts(ctx context.Context) (*AlertThresholds, error) {
	var a *AlertThresholds
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		d, _, e := fleetRecord(tx, "")
		a = d.After.Alerts
		return e
	})
	return a, err
}
func fleetExportTx(tx *sql.Tx, act Tier1ActivationSpec, gen uint64) (FleetExport, error) {
	v := FleetExport{Generation: gen, Site: evidenceDigest([]byte("fleet-document/v1/" + act.LineageID)), History: []FleetVersion{}, Drift: []string{}, Unavailable: []string{}}
	config, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return v, e
	}
	p, e := sqliteBrokerPolicy(tx)
	if e != nil {
		return v, e
	}
	rev := p.Revision
	p.Revision = 0
	mappings, e := sqliteBrokerPoolProfiles(tx)
	if e != nil {
		return v, e
	}
	profiles, e := readProfilesTx(tx, mappings)
	if e != nil {
		return v, e
	}
	d := FleetDocument{Version: 1, Servers: map[string]Resources{}, Profiles: map[string]Resources{}, Policy: p, Workflows: map[string]map[string]string{}}
	for id, h := range config.Hosts {
		if act.canEditHost(id) {
			d.Servers[id] = h.Budget
		}
	}
	for _, r := range profiles {
		if !r.Retired {
			d.Profiles[r.Name] = Resources{CPU: r.CPUMillis, RAM: r.RAMMiB, Disk: r.DiskMiB, Runners: 1}
		}
	}
	prev, seq, e := fleetRecord(tx, "")
	if e != nil {
		return v, e
	}
	if seq != 0 {
		d.Alerts = prev.After.Alerts
		d.Workflows = prev.After.Workflows
	}
	d.normalize()
	v.Current = d
	v.Revision = fleetHash([]any{v.Site, gen, seq, PolicyRevision(config), rev, profiles, d})
	if seq != 0 {
		v.Drift = fleetChanges(prev.After, d)
	}
	return v, nil
}
func (s *SQLiteStore) ExportFleet(ctx context.Context, generation uint64, leaf string, routes TeamRoutes, monitor bool) (FleetExport, error) {
	var v FleetExport
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != generation || !tier1RoleAuthorized(act, Tier1RoleOperator, leaf) {
			return ErrDenied
		}
		v, e = fleetExportTx(tx, act.Spec, generation)
		if e != nil {
			return e
		}
		if v.Current.Alerts != nil && !monitor {
			v.Unavailable = append(v.Unavailable, "incident monitor offline")
		}
		for repo, workflows := range v.Current.Workflows {
			for wf, pool := range workflows {
				if !slices.Contains(routes[pool], wf) || !documentOwns(v.Current.Policy, repo, pool) {
					v.Unavailable = append(v.Unavailable, "workflow/"+repo+"/"+wf)
				}
			}
		}
		slices.Sort(v.Unavailable)
		if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
			return e
		}
		rows, e := tx.Query(`SELECT j.operation,a.recorded_at,j.actor,j.subject FROM operator_journal j JOIN audit a ON a.sequence=j.seq WHERE j.kind='fleet_document' ORDER BY j.seq DESC LIMIT 100`)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var r FleetVersion
			if rows.Scan(&r.Operation, &r.At, &r.Actor, &r.Review) != nil {
				return ErrDenied
			}
			v.History = append(v.History, r)
		}
		return rows.Err()
	})
	return v, e
}

func documentOwns(p BrokerPolicy, repo, pool string) bool {
	for _, r := range p.Repositories {
		if r.ID == repo {
			return slices.ContainsFunc(r.Pools, func(v BrokerPoolPolicy) bool { return v.ID == pool })
		}
	}
	return false
}
func validateDocument(d, old FleetDocument, routes TeamRoutes, monitor bool) error {
	if d.Version != 1 || d.Policy.Revision != 0 || ValidateBrokerPolicy(d.Policy) != nil || d.Servers == nil || d.Profiles == nil || d.Workflows == nil || len(d.Servers) != len(old.Servers) || len(d.Profiles) > 1000 || len(d.Workflows) > 1000 {
		return ErrDenied
	}
	for id := range old.Servers {
		if _, ok := d.Servers[id]; !ok {
			return ErrDenied
		}
	}
	if a := d.Alerts; a != nil {
		if !monitor || a.Queue < 1 || a.Queue > 86400 || a.Free < 1 || a.Free > 99 || a.Stage < 60 || a.Stage > 43200 || a.Growth < 1 || a.Growth > 1<<30 || a.Anomaly != 0 && (a.Anomaly < 10 || a.Anomaly > 200) {
			return ErrDenied
		}
	}
	n := 0
	for repo, wfs := range d.Workflows {
		if len(wfs) == 0 {
			return ErrDenied
		}
		for wf, pool := range wfs {
			n++
			id, e := strconv.ParseInt(wf, 10, 64)
			if n > 1000 || e != nil || id <= 0 || strconv.FormatInt(id, 10) != wf || !documentOwns(d.Policy, repo, pool) || !slices.Contains(routes[pool], wf) {
				return ErrDenied
			}
		}
	}
	// The registered topology can change only in commissioning. Enabling
	// previously stopped work needs its separate reviewed activation path.
	if len(old.Policy.Repositories) != len(d.Policy.Repositories) {
		return ErrDenied
	}
	for i, r := range old.Policy.Repositories {
		next := d.Policy.Repositories[i]
		if r.ID != next.ID || len(r.Pools) != len(next.Pools) || r.MaxRunners == 0 && next.MaxRunners > 0 {
			return ErrDenied
		}
		for j, pool := range r.Pools {
			v := next.Pools[j]
			if v.ID != pool.ID || pool.MaxRunners == 0 && v.MaxRunners > 0 {
				return ErrDenied
			}
		}
	}
	for _, r := range d.Profiles {
		if r.Runners != 1 || r.CPU <= 0 || r.CPU%1000 != 0 || r.RAM <= 0 || r.Disk < 0 || !validStoredMagnitude(r) {
			return ErrDenied
		}
	}
	return nil
}

func (s *SQLiteStore) applyDocument(ctx context.Context, tx *sql.Tx, act Tier1ActivationSpec, d, old FleetDocument) error {
	mappings, e := sqliteBrokerPoolProfiles(tx)
	if e != nil {
		return e
	}
	// Validate names against both the requested catalog and the frozen
	// enrollment dimensions. A catalog edit never remaps a live pool.
	known := map[string]bool{}
	for name := range d.Profiles {
		known[name] = true
	}
	for _, p := range mappings {
		known[p.SizeProfile] = true
	}
	for _, b := range act.BirthScopes {
		if !act.IsPoolDetached(b.Scope.PoolID) {
			known[b.SizeProfile] = true
		}
	}
	for _, g := range d.Policy.Groups {
		for name := range g.ProfileLimits {
			if !known[name] {
				return ErrDenied
			}
		}
	}
	if m := d.Policy.Model; m != nil {
		c, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		for _, r := range m.Routes {
			if b, ok := act.PendingBirthScope(r.Pool); ok && b.Scope.Host == r.Host && b.SizeProfile == r.Profile {
				continue
			}
			if mappings[r.Pool].SizeProfile != r.Profile || !slices.Contains(c.Pools[r.Pool].Hosts, r.Host) {
				return ErrDenied
			}
		}
	}
	profiles, e := readProfilesTx(tx, mappings)
	if e != nil {
		return e
	}
	now := s.now().UTC()
	for _, profile := range profiles {
		if profile.Retired {
			continue
		}
		next, ok := d.Profiles[profile.Name]
		if ok && next == old.Profiles[profile.Name] {
			continue
		}
		if !now.After(profile.UpdatedAt) {
			return ErrBrokerConflict
		}
		if !ok {
			if len(profile.ReferencingPools) > 0 {
				return ErrDenied
			}
			if err := s.profileDeleteTx(ctx, tx, profile.Name); err != nil {
				return err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Profiles)) {
		r := d.Profiles[name]
		if old.Profiles[name] == r {
			continue
		}
		if e := s.profileUpsertTx(tx, name, r.CPU, r.RAM, r.Disk, now); e != nil {
			return e
		}
	}
	for _, id := range slices.Sorted(maps.Keys(d.Servers)) {
		b := d.Servers[id]
		if old.Servers[id] == b {
			continue
		}
		c, _, _, _, e := sqliteMetadata(tx)
		if e != nil {
			return e
		}
		change := PolicyChange{Revision: PolicyRevision(c), Target: id, Action: "host_budget", Budget: &b, Reason: "Reviewed fleet document"}
		if !act.canEditHost(id) || checkFleetBudget(tx, change) != nil {
			return ErrDenied
		}
		if err := s.applyPolicyChangeTx(ctx, tx, change, true, true, &act); err != nil {
			return err
		}
	}
	if fleetHash(d.Policy) != fleetHash(old.Policy) {
		current, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		next := d.Policy
		next.Revision = current.Revision
		if next.Groups == nil {
			next.Groups = []ServerGroup{}
		}
		if e := s.replaceBrokerDocumentTx(ctx, tx, next, nil, true, &act, true); e != nil {
			return e
		}
	}
	c, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	return checkTargetSlots(tx, d.Policy, c, &act)
}

var errDocumentPreview = errors.New("fleet preview rollback")

func (s *SQLiteStore) ReviewFleet(ctx context.Context, leaf string, edit FleetEdit, desired FleetDocument, routes TeamRoutes, monitor bool) (FleetDiff, error) {
	var diff FleetDiff
	if edit.Review != "" && (edit.Impact == nil || edit.Scenario != nil) || !nonZeroDigest(edit.Operation) || (edit.Document == "") == (edit.Previous == "") || edit.Previous != "" && !nonZeroDigest(edit.Previous) {
		return diff, ErrDenied
	}
	env := Tier1WriterEnvelope{Generation: edit.Generation, OperationID: edit.Operation, Role: Tier1RoleOperator, CallerFingerprint: leaf, OpKind: "fleet_document", RequestDigest: fleetHash([]any{edit, desired})}
	raw, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		v, e := fleetExportTx(tx, act.Spec, auth.Generation)
		if e != nil || v.Site != edit.Site || v.Revision != edit.Revision {
			return nil, ErrBrokerConflict
		}
		if edit.Previous != "" {
			prior, seq, e := fleetRecord(tx, edit.Previous)
			if e != nil || seq == 0 {
				return nil, ErrDenied
			}
			desired = prior.Before
		}
		desired.normalize()
		if e = validateDocument(desired, v.Current, routes, monitor); e != nil {
			return nil, e
		}
		diff = FleetDiff{Before: v.Current, After: desired, Changes: fleetChanges(v.Current, desired)}
		diff.Review = fleetHash([]any{"fleet-review/v1", leaf, v.Site, v.Revision, edit.Operation, edit.Previous, diff})
		if edit.Impact != nil {
			if !s.checkImpact(ctx, tx, *edit.Impact) {
				return nil, ErrBrokerConflict
			}
			diff.BindImpact(*edit.Impact)
		}
		if edit.Review != "" && (edit.Review != diff.Review || len(diff.Changes) == 0) {
			return nil, ErrBrokerConflict
		}
		if e = s.applyDocument(ctx, tx, act.Spec, desired, v.Current); e != nil {
			return nil, e
		}
		if _, e = appendOperator(tx, s.now(), auth.Generation, edit.Operation, leaf, "fleet_document", "fleet", diff.Review, diff); e != nil {
			return nil, e
		}
		after, e := fleetExportTx(tx, act.Spec, auth.Generation)
		if e != nil || fleetHash(after.Current) != fleetHash(desired) {
			return nil, ErrBrokerConflict
		}
		if edit.Review == "" {
			return nil, errDocumentPreview
		}
		return json.Marshal(diff)
	})
	if errors.Is(e, errDocumentPreview) {
		return diff, nil
	}
	if e != nil {
		return FleetDiff{}, e
	}
	if json.Unmarshal(raw, &diff) != nil {
		return FleetDiff{}, ErrBrokerConflict
	}
	return diff, nil
}

// SearchReviewedPolicies projects revision identifiers only. Private policy
// documents and operator fingerprints stay on the management surface.
func (s *SQLiteStore) SearchReviewedPolicies(ctx context.Context) ([]FleetVersion, error) {
	var versions []FleetVersion
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if _, _, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true); e != nil {
			return e
		}
		if exists, e := operatorJournal.check(tx, false); e != nil || !exists {
			return e
		}
		rows, e := tx.QueryContext(ctx, "SELECT operation,recorded_at,subject FROM operator_journal JOIN audit ON sequence=seq WHERE operator_journal.kind='fleet_document' AND audit.kind=operator_journal.kind AND request_key=operation ORDER BY seq DESC LIMIT 501")
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var v FleetVersion
			if rows.Scan(&v.Operation, &v.At, &v.Review) != nil || !nonZeroDigest(v.Review) {
				return ErrDenied
			}
			versions = append(versions, v)
		}
		return rows.Err()
	})
	return versions, err
}
