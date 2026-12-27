package admission

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

// Only verification keys are part of the writer configuration.
type EvidenceKeys map[string]string

func (k EvidenceKeys) Verify(role, challenge, signature string) bool {
	pub, e := hex.DecodeString(k[role])
	sig, err := hex.DecodeString(signature)
	return e == nil && err == nil && len(pub) == ed25519.PublicKeySize && nonZeroDigest(challenge) && ed25519.Verify(pub, []byte(challenge), sig)
}
func (k EvidenceKeys) Valid() bool {
	if len(k) > 1024 {
		return false
	}
	seen := map[string]bool{}
	for role, key := range k {
		if role == "" || !nonZeroDigest(key) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

type BulkTemplate struct {
	Field     string
	Value     uint32
	Overrides map[string]uint32
	OwnerStep bool
}
type BulkCommand struct {
	Generation                                    uint64 `json:"generation"`
	Operation                                     string `json:"operation"`
	Action                                        string `json:"action"`
	Site, Revision, Plan, Version, Target, Review string
	Targets                                       []string
	Template                                      BulkTemplate
	Impact                                        *ImpactPin
	Outcome, Signature                            string
}
type BulkTarget struct {
	ID               string
	Weight, Priority uint32
	Hosts, Pools     []string
	Allocated        int64
	Reason           string
	OwnerKey         string
}
type BulkItem struct {
	BulkTarget
	Before, After                     uint32
	Ledger, Owner, Operation, Receipt string
	Attempt                           int
	Challenges                        map[string]string
}
type BulkPlan struct {
	ID, Site, Revision, Applied, Field, Review, Undo, LastAction string
	Generation                                                   uint64
	Paused, Cancelled                                            bool
	At                                                           time.Time
	Items                                                        []BulkItem
	Impact                                                       *ImpactPin
}
type BulkView struct {
	Generation              uint64 `json:"generation"`
	Site, Revision, Version string
	Targets                 []BulkTarget
	Current                 *BulkPlan
	Preview                 *BulkPlan
	Queue                   *Impact
	Eligible                int
}

func latestBulk(tx *sql.Tx) (*BulkPlan, error) {
	if on, e := operatorJournal.check(tx, false); e != nil || !on {
		return nil, e
	}
	var data []byte
	e := tx.QueryRow("SELECT document FROM operator_journal WHERE kind='bulk' ORDER BY seq DESC LIMIT 1").Scan(&data)
	if e == sql.ErrNoRows {
		return nil, nil
	}
	var p BulkPlan
	if e != nil || json.Unmarshal(data, &p) != nil || !nonZeroDigest(p.ID) || len(p.Items) > 32 {
		return nil, ErrDenied
	}
	return &p, nil
}
func (p *BulkPlan) open() bool {
	if p == nil {
		return false
	}
	for _, x := range p.Items {
		if x.Owner == "pending" || x.Owner == "unknown" || x.Owner == "retry_safe" {
			return true
		}
	}
	return false
}
func (s *SQLiteStore) bulkSnapshot(ctx context.Context, tx *sql.Tx, gen uint64, actor string, keys EvidenceKeys) (BulkView, FleetDocument, error) {
	var v BulkView
	var doc FleetDocument
	act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if e != nil || gen != auth.Generation || actor != act.Spec.OperatorClientLeaf || !keys.Valid() {
		return v, doc, ErrDenied
	}
	f, e := fleetExportTx(tx, act.Spec, gen)
	if e != nil {
		return v, doc, e
	}
	m, e := latestMaintenance(tx)
	if e != nil {
		return v, doc, e
	}
	var ledger ForecastLedger
	if e = s.effectiveForecastTx(ctx, tx, &ledger); e != nil {
		return v, doc, e
	}
	v.Site, v.Revision, v.Generation = f.Site, f.Revision, gen
	v.Current, e = latestBulk(tx)
	if e != nil {
		return v, doc, e
	}
	v.Version = fleetHash(v.Current)
	for _, r := range f.Current.Policy.Repositories {
		x := BulkTarget{ID: r.ID, Priority: r.Priority, Weight: r.Weight, OwnerKey: keys["repository/"+r.ID]}
		for _, pool := range r.Pools {
			x.Pools = append(x.Pools, pool.ID)
			for _, host := range ledger.Config.Pools[pool.ID].Hosts {
				if !slices.Contains(x.Hosts, host) {
					x.Hosts = append(x.Hosts, host)
				}
				if m.active() && slices.Contains(m.Hosts, host) {
					x.Reason = "maintenance_lock"
				}
			}
		}
		for _, row := range ledger.Scopes.Scopes {
			if row.RepositoryID != r.ID {
				continue
			}
			if !slices.Contains(x.Hosts, row.Host) {
				x.Hosts = append(x.Hosts, row.Host)
			}
			if m.active() && slices.Contains(m.Hosts, row.Host) {
				x.Reason = "maintenance_lock"
			}
		}
		if len(x.Hosts) == 0 {
			x.Reason = "no_authorised_route"
		}
		for _, active := range ledger.Policy.Repositories {
			if active.ID == r.ID && (active.Weight != r.Weight || active.Priority != r.Priority) {
				x.Reason = "temporary_policy"
			}
		}
		for _, a := range ledger.Charges {
			if slices.Contains(x.Pools, a.Pool) {
				x.Allocated += a.Size.Runners
			}
		}
		slices.Sort(x.Hosts)
		v.Targets = append(v.Targets, x)
	}
	return v, f.Current, nil
}
func (v *BulkView) prepare(c BulkCommand, doc FleetDocument) (FleetDiff, error) {
	var diff FleetDiff
	if c.Site != v.Site || c.Revision != v.Revision || c.Version != v.Version || c.Generation != v.Generation || !nonZeroDigest(c.Plan) || v.Current.open() {
		return diff, ErrBrokerConflict
	}
	t := c.Template
	p := BulkPlan{ID: c.Plan, Site: c.Site, Revision: c.Revision, Generation: c.Generation, Field: t.Field}
	undo := map[string]BulkItem{}
	ids := c.Targets
	if c.Action == "rollback" {
		old := v.Current
		if old == nil || old.Generation != c.Generation || old.Site != v.Site || old.ID == c.Plan {
			return diff, ErrDenied
		}
		ids = nil
		t = BulkTemplate{Field: old.Field, Overrides: map[string]uint32{}}
		p.Undo = old.ID
		p.Field = t.Field
		for _, x := range old.Items {
			if x.Ledger == "applied" {
				ids = append(ids, x.ID)
				undo[x.ID] = x
				t.Overrides[x.ID] = x.Before
			}
		}
	} else if c.Action != "apply" {
		return diff, ErrDenied
	}
	if len(ids) == 0 || len(ids) > 32 || t.Field != "weight" && t.Field != "priority" {
		return diff, ErrDenied
	}
	for id := range t.Overrides {
		if !slices.Contains(ids, id) {
			return diff, ErrDenied
		}
	}
	next := doc
	next.Policy.Repositories = slices.Clone(doc.Policy.Repositories)
	for i, id := range ids {
		if !routeUUID(id) || slices.Contains(ids[:i], id) {
			return diff, ErrDenied
		}
		x := BulkItem{BulkTarget: BulkTarget{ID: id, Reason: "outside_authority"}, Ledger: "excluded", Owner: "none", Operation: fleetHash([]any{c.Plan, v.Site, v.Generation, id})}
		for j, r := range next.Policy.Repositories {
			if r.ID != id {
				continue
			}
			x.BulkTarget = v.Targets[j]
			value := &next.Policy.Repositories[j].Weight
			if t.Field == "priority" {
				value = &next.Policy.Repositories[j].Priority
			}
			x.Before = *value
			x.After = t.Value
			if n, ok := t.Overrides[id]; ok {
				x.After = n
			}
			prior, rollback := undo[id]
			owner := t.OwnerStep || rollback && prior.Owner == "completed"
			switch {
			case x.Reason != "":
			case rollback && x.Before != prior.After:
				x.Reason = "field_changed"
			case owner && x.OwnerKey == "":
				x.Reason = "no_owner_authority"
			case x.After == x.Before:
				x.Reason = "unchanged"
			case x.After > 1000000 && (!rollback || t.Field != "weight") || t.Field == "weight" && x.After == 0:
				x.Reason = "invalid_value"
			default:
				*value = x.After
				x.Ledger = "proposed"
				v.Eligible++
				if owner {
					x.Owner = "pending"
				}
			}
			break
		}
		p.Items = append(p.Items, x)
	}
	v.Preview = &p
	diff = FleetDiff{Before: doc, After: next, Changes: fleetChanges(doc, next)}
	return diff, nil
}
func (p *BulkPlan) transition(v BulkView, c BulkCommand, keys EvidenceKeys) error {
	if p == nil || p.ID != c.Plan || p.Generation != v.Generation || p.Site != v.Site || c.Version != v.Version || !p.open() {
		return ErrDenied
	}
	switch c.Action {
	case "pause", "resume":
		if p.Cancelled {
			return ErrDenied
		}
		p.Paused = c.Action == "pause"
	case "cancel":
		p.Cancelled = true
		for i, x := range p.Items {
			if x.Owner == "pending" || x.Owner == "retry_safe" {
				p.Items[i].Owner = "cancelled"
			}
		}
	case "handoff", "receipt":
		index := slices.IndexFunc(p.Items, func(x BulkItem) bool { return x.ID == c.Target })
		if index < 0 {
			return ErrDenied
		}
		x := &p.Items[index]
		role := "repository/" + x.ID
		if x.OwnerKey == "" || x.OwnerKey != keys[role] {
			return ErrDenied
		}
		if c.Action == "receipt" {
			if x.Owner != "unknown" || !keys.Verify(role, x.Challenges[c.Outcome], c.Signature) {
				return ErrDenied
			}
			x.Receipt = c.Signature
			x.Owner = c.Outcome
			if p.Cancelled && x.Owner == "retry_safe" {
				x.Owner = "cancelled"
			}
			break
		}
		if p.Paused || p.Cancelled || p.Applied != v.Revision || x.Owner != "pending" && x.Owner != "retry_safe" {
			return ErrBrokerConflict
		}
		if slices.ContainsFunc(p.Items, func(y BulkItem) bool { return y.Owner == "unknown" }) {
			return ErrDenied
		}
		if !slices.ContainsFunc(v.Targets, func(y BulkTarget) bool {
			return y.ID == x.ID && y.Reason == "" && slices.Equal(x.Hosts, y.Hosts) && slices.Equal(x.Pools, y.Pools)
		}) {
			return ErrDenied
		}
		x.Attempt++
		x.Owner = "unknown"
		x.Receipt = ""
		x.Challenges = map[string]string{}
		for _, result := range []string{"completed", "refused", "retry_safe"} {
			x.Challenges[result] = fleetHash([]any{"owner-preference/v1", p.Site, p.Generation, p.Applied, p.ID, x.ID, p.Field, x.After, x.Operation, x.Attempt, result})
		}
	default:
		return ErrDenied
	}
	return nil
}

type ImpactReview func(context.Context, FleetEdit, FleetDiff) (Impact, error)

func (s *SQLiteStore) Bulk(ctx context.Context, gen uint64, actor string, c *BulkCommand, keys EvidenceKeys, routes TeamRoutes, monitor bool, compare ImpactReview) (BulkView, error) {
	var v BulkView
	var doc FleetDocument
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var e error
		v, doc, e = s.bulkSnapshot(ctx, tx, gen, actor, keys)
		return e
	})
	if e != nil || c == nil {
		return v, e
	}
	if c.Generation != gen || !nonZeroDigest(c.Operation) || !nonZeroDigest(c.Plan) {
		return v, ErrDenied
	}
	mutation := c.Action == "apply" || c.Action == "rollback"
	if mutation {
		diff, e := v.prepare(*c, doc)
		if e != nil {
			return v, e
		}
		if v.Eligible == 0 {
			return v, nil
		}
		edit := FleetEdit{Site: v.Site, Generation: gen, Operation: c.Plan, Revision: v.Revision, Document: "bulk", Impact: c.Impact}
		// Exercise the same catalog, route and policy validation with rollback.
		if _, e = s.ReviewFleet(ctx, actor, FleetEdit{Site: v.Site, Generation: gen, Operation: c.Plan, Revision: v.Revision, Document: "bulk"}, diff.After, routes, monitor); e != nil {
			return v, e
		}
		impact, e := compare(ctx, edit, diff)
		if e != nil {
			return v, e
		}
		v.Queue = &impact
		p := v.Preview
		p.Impact = &impact.Pin
		p.Review = fleetHash([]any{"bulk/v1", actor, *p, diff.Changes})
		if c.Review == "" {
			return v, nil
		}
		if c.Review != p.Review || c.Impact == nil || c.Operation != p.ID {
			return v, ErrBrokerConflict
		}
	}
	env := Tier1WriterEnvelope{Generation: gen, OperationID: c.Operation, CallerFingerprint: actor, Role: Tier1RoleOperator, OpKind: "bulk", RequestDigest: fleetHash(c)}
	_, _, _, e = s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		current, before, e := s.bulkSnapshot(ctx, tx, gen, actor, keys)
		if e != nil {
			return nil, e
		}
		now := s.now().UTC()
		p := current.Current
		if mutation {
			diff, e := current.prepare(*c, before)
			if e != nil || current.Eligible == 0 || !s.checkImpact(ctx, tx, *c.Impact) {
				return nil, ErrBrokerConflict
			}
			p = current.Preview
			p.Impact = c.Impact
			p.Review = fleetHash([]any{"bulk/v1", actor, *p, diff.Changes})
			if p.Review != c.Review || validateDocument(diff.After, before, routes, monitor) != nil {
				return nil, ErrBrokerConflict
			}
			if e = s.applyDocument(ctx, tx, act.Spec, diff.After, before); e != nil {
				return nil, e
			}
			diff.Review = c.Review
			diff.Impact = c.Impact
			if _, e = appendOperator(tx, now, gen, fleetHash([]any{"bulk/document", c.Plan}), actor, "fleet_document", "fleet", diff.Review, diff); e != nil {
				return nil, e
			}
			after, e := fleetExportTx(tx, act.Spec, gen)
			if e != nil || fleetHash(after.Current) != fleetHash(diff.After) {
				return nil, ErrBrokerConflict
			}
			p.Applied = after.Revision
			for i, x := range p.Items {
				if x.Ledger == "proposed" {
					p.Items[i].Ledger = "applied"
				}
			}
		} else if e = p.transition(current, *c, keys); e != nil {
			return nil, e
		}
		p.At = now
		p.LastAction = c.Operation
		_, e = appendOperator(tx, now, gen, c.Operation, actor, "bulk", "fleet", p.ID, p)
		return []byte("{}"), e
	})
	if e != nil {
		return v, e
	}
	return s.Bulk(ctx, gen, actor, nil, keys, routes, monitor, compare)
}
