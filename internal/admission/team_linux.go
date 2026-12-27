package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"time"
)

func (s *SQLiteStore) EnableTeamPreferences(enabled bool) { s.teamEnabled.Store(enabled) }

type TeamGrant struct {
	PriorityCeiling int64  `json:"priority_ceiling,omitempty"`
	Signature       string `json:"signature_hex,omitempty"`
	Leaf            string `json:"leaf_sha256"`
	Role            string `json:"role"`
	Repository      string `json:"repository,omitempty"`
	Host            string `json:"host,omitempty"`
	Expires         int64  `json:"expires_unix"`
}
type TeamPolicy struct {
	Version int         `json:"version"`
	Grants  []TeamGrant `json:"grants"`
}
type TeamAction struct {
	Kind     string `json:"kind"`
	Workflow string `json:"workflow,omitempty"`
	Pool     string `json:"pool,omitempty"`
	Runners  int64  `json:"runners,omitempty"`
}
type TeamChange struct {
	Request        *TeamRequest `json:"request,omitempty"`
	Generation     uint64       `json:"generation"`
	Revision       int64        `json:"revision"`
	PolicyRevision int64        `json:"policy_revision"`
	Operation      string       `json:"operation"`
	Policy         *TeamPolicy  `json:"policy,omitempty"`
	Action         *TeamAction  `json:"action,omitempty"`
	Review         string       `json:"review,omitempty"`
}
type TeamRecord struct {
	At        string      `json:"at"`
	Actor     string      `json:"actor,omitempty"`
	Operation string      `json:"operation"`
	Kind      string      `json:"kind"`
	Scope     string      `json:"scope"`
	Action    *TeamAction `json:"action,omitempty"`
}
type TeamUsage struct {
	Pool      string    `json:"pool"`
	Charged   Resources `json:"charged"`
	Held      int       `json:"held"`
	Workflows []string  `json:"workflows,omitempty"`
}
type TeamView struct {
	Requests       []RequestCase    `json:"requests,omitempty"`
	CurrentCap     int64            `json:"saved_cap"`
	Generation     uint64           `json:"generation"`
	Revision       int64            `json:"revision"`
	PolicyRevision int64            `json:"policy_revision"`
	Role           string           `json:"role"`
	Scope          string           `json:"scope"`
	Expires        int64            `json:"expires_unix,omitempty"`
	Policy         *TeamPolicy      `json:"policy,omitempty"`
	History        []TeamRecord     `json:"history"`
	Pools          []TeamUsage      `json:"pools"`
	Total          Resources        `json:"charged"`
	Mappings       []WorkflowChoice `json:"mappings"`
}
type WorkflowChoice struct {
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	Pool       string `json:"pool"`
	Until      int64  `json:"until,omitempty"`
}
type TeamRoutes map[string][]string
type teamPolicyState struct {
	policy     TeamPolicy
	revision   int64
	generation uint64
}

func (g TeamGrant) scope() string {
	if g.Host != "" {
		return "host/" + g.Host
	}
	return "repository/" + g.Repository
}
func (g TeamGrant) permits(r FleetScopeRow) bool {
	return g.Role == "fleet_admin" || (g.Host != "" && r.Host == g.Host) || (g.Repository != "" && r.RepositoryID == g.Repository)
}
func (g TeamGrant) valid(act Tier1ActivationSpec, now time.Time) bool {
	if g.PriorityCeiling < 0 || g.PriorityCeiling > 1000000 || (g.PriorityCeiling > 0) != (g.Signature != "") || g.PriorityCeiling > 0 && g.Role != "repository_admin" {
		return false
	}
	if !nonZeroDigest(g.Leaf) || g.Expires <= now.Unix() || g.Expires > now.Add(366*24*time.Hour).Unix() || (g.Host == "") == (g.Repository == "") {
		return false
	}
	if g.Host != "" && !validHostID(g.Host) || g.Repository != "" && !routeUUID(g.Repository) {
		return false
	}
	switch g.Role {
	case "repository_admin", "developer":
		if g.Repository == "" {
			return false
		}
	case "server_operator":
		if g.Host == "" {
			return false
		}
	case "auditor":
	default:
		return false
	}
	if slices.Contains([]string{act.OperatorClientLeaf, act.GatewayClientLeaf, act.AllocatorClientLeaf}, g.Leaf) {
		return false
	}
	for _, o := range act.Owners {
		if o.OwnerClientLeaf == g.Leaf || o.OwnerServerLeaf == g.Leaf {
			return false
		}
	}
	for _, b := range act.BirthScopes {
		if b.BirthClientLeaf == g.Leaf || b.Authority.ClientFingerprint == g.Leaf {
			return false
		}
	}
	for _, sc := range act.Scopes {
		if sc.Authority.ClientFingerprint == g.Leaf {
			return false
		}
	}
	return true
}
func loadTeamPolicy(tx *sql.Tx) (teamPolicyState, error) {
	s := teamPolicyState{policy: TeamPolicy{Version: 1, Grants: []TeamGrant{}}}
	if exists, err := operatorJournal.check(tx, false); err != nil || !exists {
		return s, err
	}
	var body []byte
	err := tx.QueryRow("SELECT seq,generation,document FROM operator_journal WHERE kind='team_policy' ORDER BY seq DESC LIMIT 1").Scan(&s.revision, &s.generation, &body)
	if err == sql.ErrNoRows {
		return s, nil
	}
	if err != nil || json.Unmarshal(body, &s.policy) != nil || s.policy.Version != 1 || s.policy.Grants == nil || len(s.policy.Grants) > 128 {
		return s, ErrDenied
	}
	return s, nil
}
func (s teamPolicyState) principal(act Tier1ActivationSpec, generation uint64, leaf string, now time.Time) (TeamGrant, error) {
	if leaf == act.OperatorClientLeaf && nonZeroDigest(leaf) {
		return TeamGrant{Leaf: leaf, Role: "fleet_admin"}, nil
	}
	if s.generation != generation {
		return TeamGrant{}, ErrDenied
	}
	var match TeamGrant
	for _, g := range s.policy.Grants {
		if g.Leaf == leaf {
			if match.Leaf != "" || !g.valid(act, now) {
				return TeamGrant{}, ErrDenied
			}
			match = g
		}
	}
	if match.Leaf == "" {
		return TeamGrant{}, ErrDenied
	}
	return match, nil
}

func (s teamPolicyState) version(tx *sql.Tx, g TeamGrant) (int64, error) {
	if s.revision == 0 || g.Role == "fleet_admin" {
		return s.revision, nil
	}
	var seq int64
	err := tx.QueryRow("SELECT coalesce(max(seq),?) FROM operator_journal WHERE kind IN ('team_mapping','team_request') AND scope=? AND seq>?", s.revision, g.scope(), s.revision).Scan(&seq)
	return seq, err
}

func (s teamPolicyState) mappings(tx *sql.Tx, act Tier1ActivationSpec, generation uint64, now time.Time) ([]WorkflowChoice, error) {
	if s.revision == 0 || s.generation != generation {
		return nil, nil
	}
	rows, err := tx.Query(`SELECT actor,document FROM operator_journal WHERE seq IN
 (SELECT max(seq) FROM operator_journal WHERE kind='team_mapping' AND seq>? AND generation=? GROUP BY scope,subject) ORDER BY seq LIMIT 1001`, s.revision, generation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkflowChoice
	for rows.Next() {
		var leaf string
		var b []byte
		var a TeamAction
		if rows.Scan(&leaf, &b) != nil || json.Unmarshal(b, &a) != nil {
			return nil, ErrDenied
		}
		grant, e := s.principal(act, generation, leaf, now)
		if e == nil && grant.Role == "repository_admin" && a.Kind == "prefer" {
			out = append(out, WorkflowChoice{grant.Repository, a.Workflow, a.Pool, grant.Expires})
		}
	}
	// The projection has a hard bound. Never activate a truncated subset.
	if len(out) > 1000 {
		return nil, ErrDenied
	}
	return out, rows.Err()
}

func (s *SQLiteStore) TeamRead(ctx context.Context, generation uint64, leaf string, routes TeamRoutes, inputs ...TeamInputs) (TeamView, error) {
	var v TeamView
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation {
			return ErrDenied
		}
		now := s.now()
		t, err := loadTeamPolicy(tx)
		if err != nil {
			return err
		}
		grant, err := t.principal(act.Spec, generation, leaf, now)
		if err != nil {
			return err
		}
		admin := grant.Role == "fleet_admin"
		p, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		scopes, err := fleetScopesTx(tx, act, auth, p, now)
		if err != nil {
			return err
		}
		v = TeamView{Generation: generation, Revision: t.revision, PolicyRevision: p.Revision, Role: grant.Role, Scope: grant.scope(), Expires: grant.Expires, History: []TeamRecord{}, Pools: []TeamUsage{}, Mappings: []WorkflowChoice{}}
		v.Revision, err = t.version(tx, grant)
		if err != nil {
			return err
		}
		if admin {
			v.Policy = &t.policy
			v.Scope = "fleet"
		}
		allowed := map[string]int{}
		for _, r := range scopes.Scopes {
			if !grant.permits(r) {
				continue
			}
			if _, dup := allowed[r.PoolID]; dup {
				return ErrDenied
			}
			row := TeamUsage{Pool: r.PoolID}
			if grant.Role == "repository_admin" || admin {
				row.Workflows = routes[r.PoolID]
			}
			allowed[r.PoolID] = len(v.Pools)
			v.Pools = append(v.Pools, row)
		}
		if !admin && len(allowed) == 0 {
			return ErrDenied
		}
		charges, err := outstandingRows(tx, &OutstandingView{ObservedAt: now})
		if err != nil {
			return err
		}
		for _, c := range charges {
			i, ok := allowed[c.Pool]
			if !ok || grant.Host != "" && c.Host != grant.Host {
				continue
			}
			if !accumulate(&v.Total, c.Size) || !accumulate(&v.Pools[i].Charged, c.Size) {
				return ErrDenied
			}
			if c.Condition == "conflict" || c.Condition == "ownership" || c.Condition == "retiring" || c.Condition == "missing" {
				v.Pools[i].Held++
			}
		}
		choices, err := t.mappings(tx, act.Spec, generation, now)
		if err != nil {
			return err
		}
		for _, m := range choices {
			if _, ok := allowed[m.Pool]; ok && (admin || m.Repository == grant.Repository) && slices.Contains(routes[m.Pool], m.Workflow) {
				v.Mappings = append(v.Mappings, m)
			}
		}
		if len(inputs) == 1 {
			v.CurrentCap = (RequestCase{Scope: v.Scope}).cap(p)
			if err = s.requestInbox(ctx, tx, &v, t, grant, act, auth, inputs[0]); err != nil {
				return err
			}
		}
		if t.revision == 0 {
			return nil
		}
		rows, err := tx.Query(`SELECT a.recorded_at,j.actor,j.operation,j.kind,j.scope,j.document FROM operator_journal j JOIN audit a ON a.sequence=j.seq
 WHERE j.kind IN ('team_policy','team_request','team_mapping') AND (? OR (j.scope=? AND j.generation=? AND j.seq>?)) ORDER BY j.seq DESC LIMIT 100`, admin, v.Scope, generation, t.revision)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r TeamRecord
			var b []byte
			if rows.Scan(&r.At, &r.Actor, &r.Operation, &r.Kind, &r.Scope, &b) != nil {
				return ErrDenied
			}
			if r.Kind != "team_policy" {
				if json.Unmarshal(b, &r.Action) != nil || r.Action == nil {
					return ErrDenied
				}
			}
			if !admin {
				if r.Action != nil && r.Action.Pool != "" {
					if _, ok := allowed[r.Action.Pool]; !ok {
						continue
					}
				}
				r.Actor = ""
			}
			v.History = append(v.History, r)
		}
		return rows.Err()
	})
	return v, err
}

func (s *SQLiteStore) TeamCurrent(ctx context.Context, v TeamView, leaf string) bool {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != v.Generation {
			return ErrDenied
		}
		t, e := loadTeamPolicy(tx)
		if e != nil {
			return ErrDenied
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil || p.Revision != v.PolicyRevision {
			return ErrDenied
		}
		g, e := t.principal(act.Spec, v.Generation, leaf, s.now())
		if e != nil {
			return e
		}
		rev, e := t.version(tx, g)
		if e != nil || rev != v.Revision {
			return ErrDenied
		}
		return nil
	}) == nil
}

func teamReview(act Tier1ActivationSpec, actor string, c TeamChange) string {
	c.Review = ""
	raw, _ := json.Marshal(c)
	return evidenceDigest([]byte("team/v1/" + act.LineageID + "/" + actor + "/" + string(raw)))
}

// Review and commit take the same path through the grant and membership
// checks. A delegated action can only record a request or a soft preference.
func (s *SQLiteStore) TeamChange(ctx context.Context, leaf string, c TeamChange, routes TeamRoutes, inputs ...TeamInputs) (string, error) {
	if c.Request != nil {
		if len(inputs) != 1 || !s.teamEnabled.Load() {
			return "", ErrDenied
		}
		return s.requestChange(ctx, leaf, c, inputs[0])
	}
	if !s.ActiveTier1WriterBound() || !nonZeroDigest(c.Operation) || (c.Policy == nil) == (c.Action == nil) {
		return "", ErrDenied
	}
	var digest string
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != c.Generation {
			return ErrDenied
		}
		now := s.now()
		t, err := loadTeamPolicy(tx)
		if err != nil {
			return ErrDenied
		}
		g, err := t.principal(act.Spec, c.Generation, leaf, now)
		if err != nil {
			return err
		}
		rev, err := t.version(tx, g)
		if err != nil || rev != c.Revision {
			return ErrDenied
		}
		p, err := sqliteBrokerPolicy(tx)
		if err != nil || p.Revision != c.PolicyRevision {
			return ErrDenied
		}
		scopes, err := fleetScopesTx(tx, act, auth, p, now)
		if err != nil {
			return err
		}
		known := func(grant TeamGrant, pool string) bool {
			return slices.ContainsFunc(scopes.Scopes, func(r FleetScopeRow) bool { return grant.permits(r) && (pool == "" || r.PoolID == pool) })
		}
		kind, scope, subject := "team_policy", "fleet", ""
		var doc any = c.Policy
		if c.Policy != nil {
			if g.Role != "fleet_admin" || c.Policy.Version != 1 || c.Policy.Grants == nil || len(c.Policy.Grants) > 128 {
				return ErrDenied
			}
			seen := map[string]bool{}
			for _, grant := range c.Policy.Grants {
				if seen[grant.Leaf] || !grant.valid(act.Spec, now) || !known(grant, "") {
					return ErrDenied
				}
				seen[grant.Leaf] = true
			}
		} else {
			a := *c.Action
			doc = a
			scope = g.scope()
			kind = "team_request"
			if !known(g, "") {
				return ErrDenied
			}
			switch a.Kind {
			case "capacity":
				if g.Role != "repository_admin" || a.Runners < 1 || a.Runners > 1000000 || a.Workflow != "" || a.Pool != "" {
					return ErrDenied
				}
			case "maintenance":
				if g.Role != "server_operator" || a.Runners != 0 || a.Workflow != "" || a.Pool != "" {
					return ErrDenied
				}
			case "prefer", "clear":
				wf, e := strconv.ParseInt(a.Workflow, 10, 64)
				if g.Role != "repository_admin" || e != nil || wf <= 0 || strconv.FormatInt(wf, 10) != a.Workflow || a.Runners != 0 || a.Pool == "" || !known(g, a.Pool) || !slices.Contains(routes[a.Pool], a.Workflow) {
					return ErrDenied
				}
				kind = "team_mapping"
				subject = a.Workflow
				var n int
				if e := tx.QueryRow("SELECT COUNT(*) FROM (SELECT DISTINCT scope,subject FROM operator_journal WHERE kind='team_mapping' AND seq>? AND (scope<>? OR subject<>?) LIMIT 1000)", t.revision, scope, subject).Scan(&n); e != nil || n >= 1000 {
					return ErrDenied
				}
			default:
				return ErrDenied
			}
		}
		digest = teamReview(act.Spec, leaf, c)
		if c.Review == "" {
			return nil
		}
		if digest != c.Review || g.Expires > 0 && s.now().Unix() >= g.Expires {
			return ErrDenied
		}
		_, err = appendOperator(tx, now, c.Generation, c.Operation, leaf, kind, scope, subject, doc)
		return err
	})
	return digest, err
}
