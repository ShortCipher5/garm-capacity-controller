package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

type UpgradeGate struct {
	Site, Authority, Build, Backup, Readiness string
	Generation                                uint64
	Head, Epoch, Charged, Slots               int64
	Schema                                    int
	Until                                     time.Time
	Blocks, Drain                             []string
}
type ReleaseChange struct {
	Current, Proposed, Compatibility, Proof string
	Before, After                           []string
	Irreversible                            bool
}
type ReleaseSpec struct {
	Backend, Cohort string
	Versions        map[string]ReleaseChange
}
type UpgradeObservation struct {
	Complete                                                         bool
	At                                                               time.Time
	Observed                                                         map[string]string
	Evidence, Authority                                              string
	Healthy, Expected, Queued, P95Seconds, Errors, Turnover, Seconds int64
	IdleRegistrations, Running                                       int64
}
type UpgradeStage struct {
	Components, Renew, Retain, Owners, Added, Removed []string
	Exclusive, ForwardOnly                            bool
	Recovery                                          string
}
type UpgradeEntry struct {
	Index                                                           int
	Action, Operation, Backup, Review, Approval, Witness, Signature string
	Recorded                                                        time.Time
	Readback                                                        UpgradeObservation
	Changes                                                         map[string]int64
	Stop                                                            []string
}
type UpgradePlan struct {
	ID, Site, State, Trust string
	Generation             uint64
	Spec                   ReleaseSpec
	Stages                 []UpgradeStage
	Index                  int
	Entries                []UpgradeEntry
}
type UpgradeCommand struct {
	Generation                                 uint64 `json:"generation"`
	Operation                                  string `json:"operation"`
	Action                                     string `json:"action"`
	Plan, Version, Approval, Signature, Review string
	Spec                                       ReleaseSpec
	Sample                                     UpgradeObservation
}
type UpgradeView struct {
	Generation                         uint64 `json:"generation"`
	Gate                               UpgradeGate
	Version                            string
	Current, Preview                   *UpgradePlan
	Checks                             []string
	Next                               *UpgradeEntry
	ObserverVerified, ReviewerVerified bool
}

var releaseOrder = []string{"protocol", "schema", "writer", "gateway", "controller", "allocator", "provisioner", "observer", "garm", "incus", "image", "runner", "ui"}
var renewals = []struct {
	name, owner string
	parts       []string
}{
	{"role visibility", "UI reviewer", []string{"ui", "writer", "gateway", "protocol"}},
	{"installation and custody", "host custodian", []string{"schema", "writer", "controller", "observer", "incus", "image", "protocol"}},
	{"turnover and retirement", "workflow owner", []string{"writer", "gateway", "controller", "provisioner", "incus", "garm", "image", "runner", "protocol"}},
	{"concurrency and idle recovery", "capacity operator", []string{"schema", "controller", "writer", "allocator", "provisioner", "garm", "incus", "protocol"}},
	{"measurement", "observer reviewer", []string{"observer", "controller", "garm", "runner", "image", "writer"}},
	{"disabled recovery", "recovery custodian", []string{"schema", "protocol", "controller", "writer", "incus", "garm", "provisioner"}},
}

func releaseStages(spec ReleaseSpec) ([]UpgradeStage, []string, error) {
	if !slices.Contains([]string{"DIR", "ZFS"}, spec.Backend) || !nonZeroDigest(spec.Cohort) || len(spec.Versions) != len(releaseOrder) {
		return nil, nil, ErrDenied
	}
	var changed, blocks []string
	exclusive := false
	for _, id := range releaseOrder {
		x, ok := spec.Versions[id]
		if !ok || len(x.Before) > 64 || len(x.After) > 64 || !slices.Contains([]string{"unknown", "mixed", "offline", "same"}, x.Compatibility) {
			return nil, nil, ErrDenied
		}
		for _, c := range append(slices.Clone(x.Before), x.After...) {
			if !validAdminText(c, 64) {
				return nil, nil, ErrDenied
			}
		}
		if !nonZeroDigest(x.Current) || !nonZeroDigest(x.Proposed) {
			blocks = append(blocks, id+" digest unavailable")
		}
		if x.Current == x.Proposed {
			if !slices.Equal(x.Before, x.After) || x.Irreversible {
				blocks = append(blocks, id+" capability mismatch")
			}
			continue
		}
		if x.Compatibility != "mixed" && x.Compatibility != "offline" || !nonZeroDigest(x.Proof) {
			blocks = append(blocks, id+" compatibility unknown")
		}
		changed = append(changed, id)
		exclusive = exclusive || x.Compatibility == "offline" || x.Irreversible || id == "schema"
	}
	if len(changed) == 0 {
		blocks = append(blocks, "no change")
	}
	if spec.Backend != "DIR" {
		blocks = append(blocks, "separate backend qualification required")
	}
	var stages []UpgradeStage
	for _, id := range changed {
		group := []string{id}
		if exclusive {
			group = changed
		}
		stage := UpgradeStage{Components: group, Exclusive: exclusive, Recovery: "Review previously compatible digests in reverse order. Keep intake held."}
		for _, part := range group {
			x := spec.Versions[part]
			if x.Irreversible || part == "schema" {
				stage.ForwardOnly = true
				stage.Recovery = "Forward repair only. Rehearse a disabled copy separately and preserve all later charges."
			}
			for _, name := range x.After {
				if !slices.Contains(x.Before, name) {
					stage.Added = append(stage.Added, part+"/"+name)
				}
			}
			for _, name := range x.Before {
				if !slices.Contains(x.After, name) {
					stage.Removed = append(stage.Removed, part+"/"+name)
				}
			}
		}
		for _, rule := range renewals {
			if slices.ContainsFunc(group, func(x string) bool { return slices.Contains(rule.parts, x) }) {
				stage.Renew = append(stage.Renew, rule.name)
				stage.Owners = append(stage.Owners, rule.owner)
			} else {
				stage.Retain = append(stage.Retain, rule.name)
			}
		}
		stages = append(stages, stage)
		if exclusive {
			break
		}
	}
	return stages, blocks, nil
}
func currentUpgrade(tx *sql.Tx) (*UpgradePlan, error) {
	if installed, e := operatorJournal.check(tx, false); e != nil || !installed {
		return nil, e
	}
	var b []byte
	e := tx.QueryRow("SELECT document FROM operator_journal WHERE kind='upgrade' ORDER BY seq DESC LIMIT 1").Scan(&b)
	if e == sql.ErrNoRows {
		return nil, nil
	}
	var p UpgradePlan
	if e != nil || json.Unmarshal(b, &p) != nil || p.Index < 0 || p.Index > len(p.Stages) || len(p.Entries) > 64 || !nonZeroDigest(p.ID) {
		return nil, ErrDenied
	}
	return &p, nil
}
func (x UpgradeObservation) compare(base UpgradeObservation) (map[string]int64, []string) {
	d := map[string]int64{"healthy": x.Healthy - base.Healthy, "queue": x.Queued - base.Queued, "p95_seconds": x.P95Seconds - base.P95Seconds, "errors": x.Errors - base.Errors, "turnover": x.Turnover - base.Turnover}
	var stop []string
	if x.Seconds != base.Seconds || base.Expected != x.Expected {
		stop = append(stop, "incomparable windows")
	}
	if x.Healthy != x.Expected || d["errors"] > 0 || d["queue"] > 0 || d["p95_seconds"] > 0 || d["turnover"] < 0 {
		stop = append(stop, "health or service regression")
	}
	if x.Authority != base.Authority {
		stop = append(stop, "authority changed")
	}
	return d, stop
}
func (v *UpgradeView) project(c UpgradeCommand, keys EvidenceKeys, now time.Time) error {
	g := v.Gate
	if c.Generation != g.Generation || c.Version != v.Version || !nonZeroDigest(c.Plan) || !nonZeroDigest(c.Operation) {
		return ErrDenied
	}
	trust := fleetHash([]string{keys["upgrade-reviewer"], keys["upgrade-observer"]})
	p := v.Current
	if c.Action == "plan" || c.Action == "declare" {
		if p != nil && p.State != "complete" && p.State != "stopped" && p.State != "declared" {
			return ErrDenied
		}
		if p != nil && p.ID == c.Plan {
			return ErrDenied
		}
		p = &UpgradePlan{ID: c.Plan, Site: g.Site, Generation: g.Generation, Trust: trust, Spec: c.Spec, State: "hold"}
	} else {
		if p == nil || p.ID != c.Plan || p.Site != g.Site || p.Generation != g.Generation || p.State == "complete" || p.State == "stopped" || p.Index >= len(p.Stages) {
			return ErrDenied
		}
		clone := *p
		clone.Entries = slices.Clone(p.Entries)
		p = &clone
	}
	v.Preview = p
	entry := UpgradeEntry{Index: p.Index, Action: c.Action, Recorded: now, Operation: c.Operation, Backup: g.Backup, Readback: c.Sample, Signature: c.Signature, Approval: c.Approval}
	v.Next = &entry
	if c.Action == "stop" {
		if p.State == "interrupted" {
			return ErrDenied
		}
		if p.State == "awaiting_readback" {
			p.State = "interrupted"
		} else {
			p.State = "stopped"
		}
		entry.Readback = UpgradeObservation{}
		entry.Approval = ""
		entry.Signature = ""
		entry.Review = fleetHash([]any{"upgrade-stop/v1", c.Version, p.ID})
		return nil
	}
	stages, blocks, e := releaseStages(p.Spec)
	if e != nil {
		return e
	}
	p.Stages = stages
	if c.Action == "declare" {
		p.State = "declared"
		entry.Readback = UpgradeObservation{}
		entry.Approval = ""
		entry.Signature = ""
		entry.Review = fleetHash([]any{"upgrade-declaration/v1", c.Version, p})
		entry.Stop = blocks
		return nil
	}
	v.Checks = append(blocks, g.Blocks...)
	if !keys.Valid() || trust != p.Trust || keys["upgrade-reviewer"] == "" || keys["upgrade-observer"] == "" {
		v.Checks = append(v.Checks, "independent evidence keys unavailable or changed")
	}
	if !now.Before(g.Until) {
		v.Checks = append(v.Checks, "readiness expired")
	}
	x := c.Sample
	if !x.Complete || x.At.After(now) || now.Sub(x.At) > 5*time.Minute || x.At.IsZero() || !nonZeroDigest(x.Evidence) || x.Authority != g.Authority || x.Expected <= 0 || x.Expected > 1000000 || x.Seconds < 60 || x.Seconds > 86400 || x.Healthy > x.Expected || min(x.Healthy, x.Queued, x.P95Seconds, x.Errors, x.Turnover, x.IdleRegistrations, x.Running) < 0 {
		v.Checks = append(v.Checks, "fresh complete signed metrics and unchanged authority required")
	}
	expected := map[string]string{}
	for id, y := range p.Spec.Versions {
		expected[id] = y.Current
	}
	for i, stage := range stages {
		if i < p.Index || i == p.Index && c.Action == "receipt" {
			for _, id := range stage.Components {
				expected[id] = p.Spec.Versions[id].Proposed
			}
		}
	}
	if !maps.Equal(expected, x.Observed) {
		v.Checks = append(v.Checks, "observed inventory does not match this step")
	}
	if len(stages) > p.Index && (stages[p.Index].Exclusive || !slices.Equal(stages[p.Index].Components, []string{"ui"})) {
		v.Checks = append(v.Checks, g.Drain...)
		if x.IdleRegistrations != 0 || x.Running != 0 || g.Charged != 0 {
			v.Checks = append(v.Checks, "drain incomplete")
		}
	}
	if g.Charged > g.Slots || g.Slots <= 0 {
		v.Checks = append(v.Checks, "insufficient safe capacity")
	}
	if len(p.Entries) > 0 {
		last := p.Entries[len(p.Entries)-1]
		if !x.At.After(last.Recorded) {
			v.Checks = append(v.Checks, "collect readback after the preceding receipt")
		}
		entry.Changes, entry.Stop = x.compare(p.Entries[0].Readback)
	}
	switch c.Action {
	case "plan", "hold":
		if p.State != "hold" {
			return ErrDenied
		}
		if x.Healthy != x.Expected || len(entry.Stop) > 0 {
			v.Checks = append(v.Checks, "baseline unhealthy or degraded")
		}
		if c.Action == "hold" {
			p.State = "awaiting_readback"
		}
	case "unchanged":
		if p.State != "interrupted" {
			return ErrDenied
		}
		p.State = "stopped"
	case "receipt":
		if p.State != "awaiting_readback" && p.State != "interrupted" {
			return ErrDenied
		}
		interrupted := p.State == "interrupted"
		p.Index++
		p.State = "hold"
		if p.Index == len(stages) {
			p.State = "complete"
		}
		if len(entry.Stop) > 0 || interrupted {
			p.State = "stopped"
		}
	default:
		return ErrDenied
	}
	entry.Witness = fleetHash([]any{"upgrade-observation/v1", g.Site, g.Generation, c.Plan, c.Action, entry.Index, c.Version, p.Spec, x})
	entry.Review = fleetHash([]any{"upgrade-review/v1", entry.Witness, g.Backup, g.Readiness, g.Schema, g.Epoch, g.Charged, g.Slots, trust, stages})
	v.ObserverVerified = keys.Verify("upgrade-observer", entry.Witness, c.Signature)
	v.ReviewerVerified = keys.Verify("upgrade-reviewer", entry.Review, c.Approval)
	return nil
}
func (s *SQLiteStore) Upgrade(ctx context.Context, g UpgradeGate, actor string, c *UpgradeCommand, keys EvidenceKeys) (UpgradeView, error) {
	v := UpgradeView{Gate: g, Generation: g.Generation}
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != g.Generation || act.Spec.OperatorClientLeaf != actor {
			return ErrDenied
		}
		v.Gate.Site = fleetHash([]string{"upgrade/v1", act.Spec.LineageID})
		v.Gate.Authority = fleetHash([]any{act.Spec.WriterAuthorityID, auth.Generation})
		if tx.QueryRow("PRAGMA user_version").Scan(&v.Gate.Schema) != nil {
			return ErrDenied
		}
		v.Current, e = currentUpgrade(tx)
		v.Version = fleetHash(v.Current)
		return e
	})
	if c == nil || e != nil {
		return v, e
	}
	if e = v.project(*c, keys, s.now().UTC()); e != nil || c.Review == "" {
		return v, e
	}
	if c.Review != v.Next.Review || len(v.Checks) != 0 || c.Action != "stop" && c.Action != "declare" && (!v.ObserverVerified || !v.ReviewerVerified) {
		return v, ErrDenied
	}
	env := Tier1WriterEnvelope{Generation: g.Generation, OperationID: c.Operation, CallerFingerprint: actor, Role: Tier1RoleOperator, OpKind: "upgrade", RequestDigest: fleetHash(c), RequireSequence: c.Action != "stop" && c.Action != "declare", ExpectedSequence: g.Head}
	_, _, _, e = s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		prior, e := currentUpgrade(tx)
		now := s.now().UTC()
		if e != nil || fleetHash(prior) != v.Version || c.Action != "stop" && c.Action != "declare" && (!now.Before(g.Until) || now.Sub(c.Sample.At) > 5*time.Minute) {
			return nil, ErrBrokerConflict
		}
		p := v.Preview
		v.Next.Recorded = now
		p.Entries = append(p.Entries, *v.Next)
		_, e = appendOperator(tx, now, g.Generation, c.Operation, actor, "upgrade", "fleet", p.ID, p)
		return []byte("{}"), e
	})
	if e != nil {
		return v, e
	}
	return s.Upgrade(ctx, g, actor, nil, keys)
}
