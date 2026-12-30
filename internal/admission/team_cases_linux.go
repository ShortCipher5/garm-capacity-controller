package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

type TeamRequest struct {
	Evidence string `json:"evidence_sha256,omitempty"`
	Action   string `json:"action"`
	ID       string `json:"id,omitempty"`
	Sequence int64  `json:"sequence,omitempty"`
	Runners  int64  `json:"runners,omitempty"`
	Start    int64  `json:"start_unix,omitempty"`
	Until    int64  `json:"until_unix,omitempty"`
	Reason   string `json:"reason"`
}
type RequestStep struct {
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Operation string `json:"operation"`
	At        int64  `json:"at_unix"`
	Sequence  int64  `json:"sequence"`
}
type RequestCase struct {
	ID         string         `json:"id"`
	Generation uint64         `json:"generation"`
	Delegation int64          `json:"delegation"`
	Owner      string         `json:"owner"`
	Scope      string         `json:"scope"`
	Kind       string         `json:"kind"`
	State      string         `json:"state"`
	Reason     string         `json:"justification"`
	Original   int64          `json:"current_cap"`
	Runners    int64          `json:"requested_cap"`
	Start      int64          `json:"start_unix"`
	Until      int64          `json:"until_unix"`
	Reviewer   string         `json:"reviewer,omitempty"`
	Approval   string         `json:"approval,omitempty"`
	Applied    string         `json:"applied_operation,omitempty"`
	Revision   int64          `json:"policy_revision"`
	History    []RequestStep  `json:"history"`
	Routing    string         `json:"routing,omitempty"`
	Impact     *RequestImpact `json:"impact,omitempty"`
}
type requestRecord struct {
	RequestCase
	Command string `json:"command_sha256"`
}
type TeamDemand struct {
	Repository string
	Pool       string
	Key        string
	Low, High  int64
}
type TeamInputs struct {
	Maintenance bool
	Observed    time.Time
	Jobs        []TeamDemand
	Routes      TeamRoutes
}
type RequestImpact struct {
	Targets    []QueueTarget `json:"queue_targets,omitempty"`
	Ready      bool          `json:"inventory_ready"`
	Observed   time.Time     `json:"queue_at,omitzero"`
	Current    int64         `json:"saved_cap"`
	Charged    int64         `json:"charged"`
	GlobalFree int64         `json:"fleet_runner_headroom"`
	Runnable   int           `json:"eligible_lanes_now"`
	Proposed   int           `json:"eligible_lanes_after"`
	Affected   []string      `json:"affected_pools_and_workflows"`
	Waiting    int           `json:"affected_jobs"`
	Estimated  int           `json:"wait_samples"`
	Low        int64         `json:"min_wait_seconds"`
	High       int64         `json:"max_wait_seconds"`
	Displaced  int           `json:"queued_at_risk"`
	Reason     string        `json:"hold,omitempty"`
	Digest     string        `json:"evidence_sha256"`
}

func (r RequestCase) last() RequestStep { return r.History[len(r.History)-1] }
func (r RequestCase) owned(t teamPolicyState, a Tier1ActivationRecord, auth Tier1WriterAuthorityState, now time.Time) bool {
	g, e := t.principal(a.Spec, auth.Generation, r.Owner, now)
	return e == nil && t.revision == r.Delegation && auth.Generation == r.Generation && g.scope() == r.Scope && (r.Kind == "capacity" && g.Role == "repository_admin" || r.Kind == "maintenance" && g.Role == "server_operator")
}
func (r RequestCase) matches(sc FleetScopeRow) bool {
	return r.Scope == "repository/"+sc.RepositoryID || r.Scope == "host/"+sc.Host
}
func (r RequestCase) cap(p BrokerPolicy) int64 {
	for _, repo := range p.Repositories {
		if r.Scope == "repository/"+repo.ID {
			return repo.MaxRunners
		}
	}
	return 0
}

// Use the last durable event for each case. The scope predicate also
// applies to archived requests submitted before the inbox was introduced.
func readCases(tx *sql.Tx, scope, id string, open bool) ([]RequestCase, error) {
	if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
		return nil, e
	}
	q := `WITH events AS (SELECT seq,CASE WHEN kind='team_request' THEN operation ELSE subject END id FROM operator_journal WHERE kind IN ('team_request','team_case') AND (?='' OR scope=?)),
 latest AS (SELECT max(seq) seq,id FROM events WHERE (?='' OR id=?) GROUP BY id)
 SELECT j.seq,j.operation,j.actor,j.generation,j.scope,j.kind,j.document,a.recorded_at,l.id FROM latest l JOIN operator_journal j ON j.seq=l.seq JOIN audit a ON a.sequence=j.seq AND a.kind=j.kind AND a.request_key=j.operation`
	if open {
		q += " WHERE j.kind='team_case' AND json_extract(CAST(j.document AS TEXT),'$.state') IN ('applied','approved','submitted','information','revised')"
	}
	q += " ORDER BY j.seq DESC LIMIT 257"
	rows, e := tx.Query(q, scope, scope, id, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []RequestCase
	for rows.Next() {
		var seq int64
		var gen uint64
		var op, actor, sc, kind, stamp, key string
		var raw []byte
		if rows.Scan(&seq, &op, &actor, &gen, &sc, &kind, &raw, &stamp, &key) != nil {
			return nil, ErrDenied
		}
		var r RequestCase
		if kind == "team_request" {
			var a TeamAction
			at, e := time.Parse(time.RFC3339Nano, stamp)
			if e != nil || json.Unmarshal(raw, &a) != nil {
				return nil, ErrDenied
			}
			r = RequestCase{ID: op, Scope: sc, Generation: gen, Owner: actor, Kind: a.Kind, State: "legacy", Runners: a.Runners, History: []RequestStep{{"legacy", "Revision required", op, at.Unix(), seq}}}
		} else if json.Unmarshal(raw, &r) != nil || r.ID != key || r.Scope != sc || len(r.History) == 0 || r.last().Operation != op || r.last().Sequence != seq || r.last().State != r.State {
			return nil, ErrDenied
		}
		out = append(out, r)
	}
	if len(out) > 256 && open {
		return nil, ErrDenied
	}
	return out, rows.Err()
}

func recordCase(tx *sql.Tx, r *RequestCase, gen uint64, actor, op, command, state, reason string, now time.Time) error {
	var next int64
	if tx.QueryRow("SELECT coalesce(max(sequence),0)+1 FROM audit").Scan(&next) != nil {
		return ErrDenied
	}
	r.Impact = nil
	r.State = state
	r.History = append(r.History, RequestStep{state, reason, op, now.Unix(), next})
	seq, e := appendOperator(tx, now, gen, op, actor, "team_case", r.Scope, r.ID, requestRecord{*r, command})
	if e != nil || seq != next {
		return ErrDenied
	}
	return nil
}

// The saved policy remains the rollback point. Only the effective repository
// ceiling changes. The same check runs during planning and inside admission.
func (s *SQLiteStore) effectiveRequestPolicy(tx *sql.Tx, p BrokerPolicy) (BrokerPolicy, error) {
	if s.ActiveTier1WriterBound() && s.trial.Load() != nil {
		var err error
		p, err = s.trialPolicy(tx, p)
		if err != nil {
			return p, err
		}
	}
	if !s.ActiveTier1WriterBound() || !s.teamEnabled.Load() {
		return p, nil
	}
	t, e := loadTeamPolicy(tx)
	if e != nil || t.revision == 0 {
		return p, e
	}
	list, e := readCases(tx, "", "", true)
	if e != nil {
		return p, e
	}
	if !slices.ContainsFunc(list, func(r RequestCase) bool { return r.Kind == "capacity" && r.State == "applied" }) {
		return p, nil
	}
	a, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if e != nil {
		return p, e
	}
	p.Repositories = slices.Clone(p.Repositories)
	now := s.now()
	seen := map[string]bool{}
	for _, r := range list {
		if r.Kind != "capacity" || r.State != "applied" || r.Revision != p.Revision || r.Until <= now.Unix() || now.Unix() < r.Start || !r.owned(t, a, auth, now) || r.Reviewer != a.Spec.OperatorClientLeaf || !nonZeroDigest(r.Approval) {
			continue
		}
		if seen[r.Scope] || r.cap(p) != r.Original || r.Runners <= r.Original || r.Original < 1 {
			return p, ErrDenied
		}
		seen[r.Scope] = true
		for i, repo := range p.Repositories {
			if r.Scope == "repository/"+repo.ID {
				p.Repositories[i].MaxRunners = r.Runners
			}
		}
	}
	return p, ValidateBrokerPolicy(p)
}

func caseImpact(r RequestCase, v ForecastLedger, in TeamInputs, m MaintenanceRecord) RequestImpact {
	x := RequestImpact{Ready: v.Ready, Observed: in.Observed, Current: r.cap(v.Policy), GlobalFree: v.Config.Global.Runners}
	groups := map[string]bool{}
	repos, pools, hosts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, row := range v.Scopes.Scopes {
		if !r.matches(row) {
			continue
		}
		groups[row.GroupID] = true
		repos[row.RepositoryID] = true
		pools[row.PoolID] = true
		hosts[row.Host] = true
		x.Affected = append(x.Affected, row.PoolID+" • "+strings.Join(in.Routes[row.PoolID], ", "))
		if v.ForecastConstraint(row, v.Charges) == "" {
			x.Runnable++
		}
		if r.Kind == "capacity" {
			row.RepositoryLimit = r.Runners
			if v.ForecastConstraint(row, v.Charges) == "" {
				x.Proposed++
			}
		}
	}
	if v.Policy.Targets != nil {
		for _, target := range v.Policy.Targets.Rules {
			if groups[target.Group] && (target.Repository == "" || repos[target.Repository]) {
				x.Targets = append(x.Targets, target)
			}
		}
	}
	v.Charges = slices.Clone(v.Charges)
	slices.SortFunc(v.Charges, func(a, b OutstandingCharge) int { return strings.Compare(a.Kind+"/"+a.ID, b.Kind+"/"+b.ID) })
	for _, c := range v.Charges {
		x.GlobalFree -= c.Size.Runners
		if pools[c.Pool] || r.Kind == "maintenance" && hosts[c.Host] {
			x.Charged += c.Size.Runners
		}
	}
	for _, job := range in.Jobs {
		if repos[job.Repository] && (r.Kind == "capacity" || job.Pool == "" || pools[job.Pool]) {
			x.Waiting++
			if r.Kind == "maintenance" {
				x.Displaced++
			}
			if job.High > 0 {
				if x.Estimated == 0 || x.Low > job.Low {
					x.Low = job.Low
				}
				x.Estimated++
				x.High = max(x.High, job.High)
			}
		} else if r.Kind == "capacity" && x.Proposed > x.Runnable {
			for _, row := range v.Scopes.Scopes {
				if row.RepositoryID == job.Repository && hosts[row.Host] {
					x.Displaced++
					break
				}
			}
		}
	}
	switch {
	case len(pools) == 0:
		x.Reason = "scope unavailable"
	case r.Kind == "capacity" && (x.Current <= 0 || r.Runners <= x.Current):
		x.Reason = "requires an increase to an enabled repository"
	case r.Kind == "capacity" && !v.Ready:
		x.Reason = "fresh ready inventory required"
	case r.Kind == "maintenance" && (!in.Maintenance || m.active()):
		x.Reason = "maintenance controls unavailable or busy"
	}
	x.Digest = fleetHash([]any{"request-impact/v1", x, in, v.Scopes, v.Policy, v.Config, v.Charges, m.Operation})
	if r.Kind == "maintenance" && x.Reason == "" {
		// Approval itself appends an audit row. Bind the durable approval to
		// the inventory and alternatives, then bind each command to its head.
		mc := MaintenanceCommand{Generation: r.Generation, Action: "preview", Hosts: []string{strings.TrimPrefix(r.Scope, "host/")}, Start: time.Unix(r.Start, 0).UTC(), End: time.Unix(r.Until, 0).UTC()}
		preview, err := maintenancePreview(v, in.Routes, mc, m.Operation)
		if err != nil || preview.Preview == nil {
			x.Reason = "maintenance window or route coverage unavailable"
		}
		x.Digest = fleetHash([]any{"maintenance-impact/v2", x, v.InventoryEpoch, preview.Routes})
	}
	return x
}

func (s *SQLiteStore) requestInbox(ctx context.Context, tx *sql.Tx, v *TeamView, t teamPolicyState, g TeamGrant, a Tier1ActivationRecord, auth Tier1WriterAuthorityState, in TeamInputs) error {
	admin := g.Role == "fleet_admin"
	scope := v.Scope
	if admin {
		scope = ""
	}
	cases, e := readCases(tx, scope, "", false)
	if e != nil {
		return e
	}
	active, e := readCases(tx, scope, "", true)
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	var ledger ForecastLedger
	m, e := latestMaintenance(tx)
	if e != nil {
		return e
	}
	if admin && len(cases) > 0 {
		if e = s.forecastLedgerTx(ctx, tx, &ledger); e != nil {
			return e
		}
	}
	now := s.now()
	for _, r := range append(active, cases...) {
		if seen[r.ID] || !admin && (r.Owner != g.Leaf || r.Generation != auth.Generation || r.History[0].Sequence <= t.revision || r.Delegation != 0 && r.Delegation != t.revision) {
			continue
		}
		seen[r.ID] = true
		if admin {
			if r.State != "reconciled" && r.State != "withdrawn" && r.State != "rejected" {
				impact := caseImpact(r, ledger, in, m)
				if !r.owned(t, a, auth, now) {
					impact.Reason = "requester grant changed or revision required"
				}
				if r.State == "approved" && r.Approval != r.approval(g.Leaf, impact) {
					impact.Reason = "evidence changed • review again"
				}
				r.Impact = &impact
			}
		} else {
			r.Owner = "you"
			r.Approval = ""
			if r.Reviewer != "" {
				r.Reviewer = "fleet operator"
			}
		}
		v.Requests = append(v.Requests, r)
	}
	return nil
}

func (r RequestCase) approval(actor string, x RequestImpact) string {
	return fleetHash([]any{"team-approval/v1", actor, r.ID, r.Generation, r.Delegation, r.Owner, r.Scope, r.Kind, r.Reason, r.Original, r.Runners, r.Start, r.Until, r.Revision, x.Digest})
}

func (s *SQLiteStore) requestChange(ctx context.Context, leaf string, c TeamChange, in TeamInputs) (string, error) {
	q := *c.Request
	if c.Policy != nil || c.Action != nil || !nonZeroDigest(c.Operation) || !validAdminText(q.Reason, 256) {
		return "", ErrDenied
	}
	command := fleetHash(c)
	var digest string
	run := func(tx *sql.Tx, a Tier1ActivationRecord, auth Tier1WriterAuthorityState) error {
		now := s.now().UTC()
		t, e := loadTeamPolicy(tx)
		if e != nil || t.revision == 0 || auth.Generation != c.Generation {
			return ErrDenied
		}
		g, e := t.principal(a.Spec, c.Generation, leaf, now)
		if e != nil {
			return e
		}
		admin := g.Role == "fleet_admin"
		var prior requestRecord
		var raw []byte
		e = tx.QueryRow("SELECT document FROM operator_journal WHERE operation=? AND actor=? AND kind='team_case'", c.Operation, leaf).Scan(&raw)
		if e == nil {
			if c.Review == "" || json.Unmarshal(raw, &prior) != nil || prior.Command != command || !admin && prior.Delegation != t.revision {
				return ErrDenied
			}
			digest = c.Review
			return nil
		}
		if e != sql.ErrNoRows {
			return e
		}
		rev, e := t.version(tx, g)
		if e != nil || rev != c.Revision {
			return ErrDenied
		}
		var ledger ForecastLedger
		if s.forecastLedgerTx(ctx, tx, &ledger) != nil || ledger.Policy.Revision != c.PolicyRevision {
			return ErrDenied
		}
		m, e := latestMaintenance(tx)
		if e != nil {
			return e
		}
		r := RequestCase{ID: c.Operation, Owner: leaf, Scope: g.scope(), Generation: auth.Generation, Delegation: t.revision}
		if q.Action == "submit" {
			if admin || q.ID != "" || q.Sequence != 0 {
				return ErrDenied
			}
			if g.Role == "repository_admin" {
				r.Kind = "capacity"
			} else if g.Role == "server_operator" {
				r.Kind = "maintenance"
			} else {
				return ErrDenied
			}
			active, e := readCases(tx, "", "", true)
			if e != nil || len(active) >= 256 {
				return ErrDenied
			}
			for _, old := range active {
				if old.Owner == leaf && old.Scope == r.Scope && old.Generation == auth.Generation && old.Delegation == t.revision {
					return ErrDenied
				}
			}
		} else {
			if !nonZeroDigest(q.ID) {
				return ErrDenied
			}
			rows, e := readCases(tx, "", q.ID, false)
			if e != nil || len(rows) != 1 {
				return ErrDenied
			}
			r = rows[0]
			if r.last().Sequence != q.Sequence || admin && r.Owner == leaf || !admin && (r.Owner != leaf || r.Scope != g.scope() || r.Generation != auth.Generation || r.History[0].Sequence <= t.revision) {
				return ErrDenied
			}
		}
		state, reason := q.Action, q.Reason
		editable := slices.Contains([]string{"submitted", "information", "revised", "approved", "failed", "legacy"}, r.State)
		if q.Action != "submit" && q.Action != "revise" && (q.Runners != 0 || q.Start != 0 || q.Until != 0) {
			return ErrDenied
		}
		switch q.Action {
		case "submit", "revise":
			if admin || len(r.History) > 28 || q.Action == "revise" && !editable || q.Start <= 0 || q.Until <= max(now.Unix(), q.Start) || q.Until > min(g.Expires, now.Add(30*24*time.Hour).Unix()) || q.Start < now.Add(-15*time.Minute).Unix() {
				return ErrDenied
			}
			r.Delegation = t.revision
			if !r.owned(t, a, auth, now) || !slices.ContainsFunc(ledger.Scopes.Scopes, r.matches) {
				return ErrDenied
			}
			r.Original = r.cap(ledger.Policy)
			r.Revision = ledger.Policy.Revision
			if r.Kind == "capacity" && (q.Start > now.Unix() || q.Runners <= r.Original || q.Runners > 1000000 || r.Original == 0) || r.Kind == "maintenance" && q.Runners != 0 {
				return ErrDenied
			}
			r.Runners, r.Start, r.Until, r.Reason = q.Runners, q.Start, q.Until, q.Reason
			r.Approval, r.Reviewer = "", ""
			r.Routing = "standard"
			if r.Kind == "capacity" && g.PriorityCeiling >= r.Runners && q.Until-q.Start <= 3600 {
				r.Routing = "signed short window"
			}
			state = "submitted"
			if q.Action == "revise" {
				state = "revised"
			}
		case "withdraw":
			if admin || !editable {
				return ErrDenied
			}
			state = "withdrawn"
		case "information", "reject":
			if !admin || !editable || len(r.History) > 28 && q.Action == "information" {
				return ErrDenied
			}
			if q.Action == "reject" {
				state = "rejected"
			}
		case "approve", "priority", "apply":
			if !admin || len(r.History) > 32 || !editable || r.State == "legacy" || r.State == "information" || r.Until <= now.Unix() || !r.owned(t, a, auth, now) {
				return ErrDenied
			}
			x := caseImpact(r, ledger, in, m)
			if q.Evidence != x.Digest {
				return ErrDenied
			}
			if q.Action != "apply" {
				if x.Reason != "" || r.Original != x.Current || q.Action == "priority" && (r.Routing != "signed short window" || x.Displaced > 0 || x.GlobalFree < r.Runners-r.Original || x.Observed.IsZero() || x.Proposed <= x.Runnable) {
					return ErrDenied
				}
				r.Revision = ledger.Policy.Revision
				r.Approval = r.approval(leaf, x)
				r.Reviewer = leaf
				state = "approved"
			} else {
				if r.State != "approved" || r.Reviewer != leaf {
					return ErrDenied
				}
				if t, err := latestTrial(tx); err != nil || t.Open() {
					return ErrDenied
				}
				state = "applied"
				if r.Approval != r.approval(leaf, x) || x.Reason != "" || r.Revision != ledger.Policy.Revision {
					state, reason = "failed", "Approval invalidated by changed evidence. Review again."
				} else if r.Kind == "capacity" {
					active, e := readCases(tx, r.Scope, "", true)
					if e != nil {
						return e
					}
					for _, other := range active {
						if other.State == "applied" {
							state, reason = "failed", "An earlier temporary limit is awaiting reconciliation."
						}
					}
					next := ledger.Policy
					next.Repositories = slices.Clone(next.Repositories)
					for i, repo := range next.Repositories {
						if repo.ID == strings.TrimPrefix(r.Scope, "repository/") {
							next.Repositories[i].MaxRunners = r.Runners
						}
					}
					if ValidateBrokerPolicy(next) != nil || checkActivatedPolicy(tx, next, a.Spec) != nil || checkTargetSlots(tx, next, ledger.Config, &a.Spec) != nil {
						state, reason = "failed", "Fleet policy or target conflict."
					}
				} else {
					mc := MaintenanceCommand{Generation: auth.Generation, Action: "preview", Hosts: []string{strings.TrimPrefix(r.Scope, "host/")}, Start: time.Unix(r.Start, 0).UTC(), End: time.Unix(r.Until, 0).UTC()}
					preview, e := maintenancePreview(ledger, in.Routes, mc, m.Operation)
					if e != nil || preview.Preview == nil {
						state, reason = "failed", "Maintenance preconditions changed."
					}
				}
			}
		case "reconcile":
			if !admin || r.State != "expired" && r.State != "conflict" {
				return ErrDenied
			}
			if r.Kind == "maintenance" && r.Applied != "" && m.active() {
				return ErrDenied
			}
			state = "reconciled"
		default:
			return ErrDenied
		}
		// Bind the operator view to the exact revision and evidence. No hidden
		// fleet state is returned to a delegate.
		digest = fleetHash([]any{teamReview(a.Spec, leaf, c), r, state, reason})
		if admin {
			digest = fleetHash([]any{digest, caseImpact(r, ledger, in, m), m.State})
			if r.Kind == "maintenance" && (state == "approved" || state == "applied") {
				digest = fleetHash([]any{digest, ledger.Head})
			}
		}
		if c.Review == "" {
			return nil
		}
		if c.Review != digest || g.Expires > 0 && s.now().Unix() >= g.Expires {
			return ErrDenied
		}
		if state == "applied" {
			r.Applied = c.Operation
			if r.Kind == "maintenance" {
				mc := MaintenanceCommand{Generation: auth.Generation, Action: "preview", Hosts: []string{strings.TrimPrefix(r.Scope, "host/")}, Start: time.Unix(r.Start, 0).UTC(), End: time.Unix(r.Until, 0).UTC()}
				preview, e := maintenancePreview(ledger, in.Routes, mc, m.Operation)
				if e != nil || preview.Preview == nil {
					return ErrDenied
				}
				mc = *preview.Preview
				mc.Operation = fleetHash([]any{"team-maintenance", c.Operation})
				if e = s.maintenanceTx(ctx, tx, a, auth, leaf, mc, in.Routes, 0, GuardedDirInventory{}); e != nil {
					return e
				}
				r.Applied = mc.Operation
			}
		}
		if (state == "applied" || state == "approved") && s.now().Unix() >= r.Until {
			return ErrDenied
		}
		return recordCase(tx, &r, auth.Generation, leaf, c.Operation, command, state, reason, now)
	}
	if c.Review != "" && slices.Contains([]string{"information", "reject", "approve", "priority", "apply", "reconcile"}, q.Action) {
		env := Tier1WriterEnvelope{Role: Tier1RoleOperator, CallerFingerprint: leaf, Generation: c.Generation, OperationID: c.Operation, OpKind: "team_case", RequestDigest: command}
		_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, a Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
			return nil, run(tx, a, auth)
		})
		return c.Review, e
	}
	e := s.transaction(ctx, func(tx *sql.Tx) error {
		a, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil {
			return e
		}
		return run(tx, a, auth)
	})
	return digest, e
}

func (s *SQLiteStore) ExpireRequests(ctx context.Context, gen uint64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		a, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen {
			return ErrDenied
		}
		t, e := loadTeamPolicy(tx)
		if e != nil || t.revision == 0 {
			return e
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		list, e := readCases(tx, "", "", true)
		if e != nil {
			return e
		}
		now := s.now().UTC()
		for _, r := range list {
			state, reason := "expired", "Window elapsed. Check the current policy and any maintenance separately."
			if now.Unix() < r.Until && !r.owned(t, a, auth, now) || r.State == "applied" && r.Kind == "capacity" && r.Revision != p.Revision {
				state, reason = "conflict", "Grant, generation or policy changed. Temporary authority withdrawn. Review current state."
			} else if now.Unix() < r.Until {
				continue
			}
			op := fleetHash([]any{"team-expiry/v1", r.ID, r.last().Sequence, gen})
			if e := recordCase(tx, &r, gen, auth.AuthorityID, op, op, state, reason, now); e != nil {
				return e
			}
		}
		return nil
	})
}
