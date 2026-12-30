package admission

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// RebootInput supplies proposed boot identities and the original private
// broker drafts. Never infer a missing request from the current policy.
type RebootInput struct {
	Original DormantBirthGroupReceipt `json:"original_dormant_group"`
	Boots    map[string]string        `json:"current_boots_by_pool"`
	Drafts   map[string]BrokerPolicy  `json:"original_broker_drafts_by_operation"`
}
type RebootReview struct {
	Boots       map[string]string `json:"current_boots_by_pool"`
	Input       string            `json:"input_sha256"`
	History     string            `json:"history_sha256"`
	Config      string            `json:"config_sha256"`
	Epoch       int64             `json:"original_epoch"`
	AuditCounts map[string]int    `json:"audit_classes"`
	Operations  []RebootOperation `json:"operations"`
}
type RebootOperation struct {
	Sequence int64  `json:"audit_sequence"`
	Class    string `json:"class"`
	Digest   string `json:"operation_sha256"`
}
type RebootPreflight struct {
	Route    string       `json:"route"`
	Refusals []string     `json:"refusals"`
	Review   RebootReview `json:"review"`
}

func (r *RebootPreflight) hold(reason string) {
	if !slices.Contains(r.Refusals, reason) {
		r.Refusals = append(r.Refusals, reason)
	}
}
func validateRebootTables(tx *sql.Tx) error {
	// No exemptions for a released original or a compacted grant. A new
	// nonempty table must first receive an explicit recovery classification.
	rows, e := tx.Query("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 257")
	if e != nil {
		return e
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		var name string
		if rows.Scan(&name) != nil || n > 256 {
			return ErrRenewal
		}
		switch name {
		case "profiles", "metadata", "audit", "ledger_lineage", "broker_policy", "broker_group_policy", "cancellation_totals", "tier1_active_activations", "tier1_dir_birth_enrollments", "tier1_writer_authority", "tier1_writer_operations", "tier1_reboot_fence", "sqlite_sequence", "fleet_commissioned_host_budgets":
			continue
		}
		var used bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.\""+strings.ReplaceAll(name, "\"", "\"\"")+"\")").Scan(&used) != nil || used {
			return ErrRenewal
		}
	}
	if rows.Err() != nil {
		return ErrRenewal
	}
	var total int64
	if tx.QueryRow("SELECT total FROM cancellation_totals WHERE id=1").Scan(&total) != nil || total != 0 {
		return ErrRenewal
	}
	return nil
}

// Preparing a birth records dimensions from a mandatory catalog entry.
// Admit only the exact original entries, each created once before its seal.
func rebootProfiles(tx *sql.Tx, births []Tier1BirthScope) (map[string]string, error) {
	created := map[string]string{}
	for _, b := range births {
		var at, updated string
		size := Resources{Runners: 1}
		if tx.QueryRow("SELECT cpu,ram,disk,created_at,updated_at FROM profiles WHERE name=?", b.SizeProfile).Scan(&size.CPU, &size.RAM, &size.Disk, &at, &updated) != nil ||
			size != b.Resources || at == "" || at != updated {
			return nil, ErrRenewal
		}
		created[b.SizeProfile] = at
	}
	var count int
	if tx.QueryRow("SELECT count(*) FROM profiles").Scan(&count) != nil || count != len(created) {
		return nil, ErrRenewal
	}
	return created, nil
}

type historyEvent struct{ Kind, Key, At string }
type historicalEdit struct {
	ID, Role, Actor, Kind, Request, State, Response, Hash, Created, Completed string
	Generation                                                                uint64
	Expected, Sequence                                                        int64
}

func classifyReboot(tx *sql.Tx, p DIRRenewalPlan, in RebootInput, c Config, policy BrokerPolicy, epoch int64) RebootPreflight {
	r := RebootPreflight{Route: "rebooted_administrative_pair", Refusals: []string{}}
	v := &r.Review
	v.Input = fleetHash(in)
	v.Boots = maps.Clone(in.Boots)
	v.Epoch = epoch
	ceilings := map[string]Resources{}
	for id, h := range c.Hosts {
		limit, e := fleetHostBudget(tx, id, h.Budget)
		if e != nil {
			r.hold("budget_history")
		}
		ceilings[id] = limit
	}
	v.Config = fleetHash([]any{c, ceilings})
	v.AuditCounts = map[string]int{}
	if len(in.Boots) != 2 || len(in.Drafts) > 64 {
		r.hold("scope_or_draft_count")
	}
	original := c
	original.Hosts = maps.Clone(c.Hosts)
	seen := map[string]bool{}
	for _, b := range p.Original.Spec.BirthScopes {
		seen[b.BootID] = true
	}
	pools := map[string]Tier1BirthScope{}
	for _, b := range p.Original.Spec.BirthScopes {
		boot := in.Boots[b.Scope.PoolID]
		if !routeUUID(boot) || boot == b.BootID || seen[boot] {
			r.hold("distinct_changed_boot_required")
		}
		seen[boot] = true
		pools[b.Scope.PoolID] = b
		h := original.Hosts[b.Scope.Host]
		h.Mode = "disabled"
		original.Hosts[b.Scope.Host] = h
	}
	baseline, e := dormantTwoLanePolicy(original, p.Original.Spec.BirthScopes)
	if e != nil || len(pools) != 2 {
		r.hold("original_pair_missing")
	}
	if validateRebootTables(tx) != nil || requireUnusedBirthLedger(tx, true) != nil || checkDirHandover(tx) != nil {
		r.hold("workload_or_unclassified_state")
	}
	if p.LastAudit < 1 || p.LastAudit > 100000 {
		r.hold("history_bound")
		return r
	}
	profiles, err := rebootProfiles(tx, p.Original.Spec.BirthScopes)
	if err != nil {
		r.hold("profile_history")
	}
	rows, e := tx.Query("SELECT sequence,kind,request_key,recorded_at FROM audit WHERE sequence<=? ORDER BY sequence", p.LastAudit)
	if e != nil {
		r.hold("audit_unavailable")
		return r
	}
	events := map[int64]historyEvent{}
	history := fleetHash([]any{"dir-reboot-history/v1", p.Original.PayloadHash})
	var opened int64
	claimed := map[int64]bool{}
	migrations := 2
	for rows.Next() {
		var seq int64
		var event historyEvent
		if rows.Scan(&seq, &event.Kind, &event.Key, &event.At) != nil || seq != int64(len(events)+1) {
			r.hold("audit_gap")
			break
		}
		if _, e := time.Parse(time.RFC3339Nano, event.At); e != nil {
			r.hold("audit_time")
		}
		events[seq] = event
		history = fleetHash([]any{history, seq, event})
		class := "unclassified"
		switch {
		case migrations <= 32 && event.Kind == fmt.Sprintf("schema_migrated_v%d", migrations) && event.Key == "":
			migrations++
			class = "migration"
		case event.Kind == tier1ActiveMigrationAudit && event.Key == p.Original.Spec.LineageID:
			class = "migration"
		case event.Kind == "profile_upserted" && seq < p.Original.RecordSequence && event.At != "" && profiles[event.Key] == event.At:
			delete(profiles, event.Key)
			class = "original_profile"
		case event.Kind == "dir_birth_prepared" && slices.ContainsFunc(p.Original.Spec.BirthScopes, func(b Tier1BirthScope) bool {
			return event.Key == b.ReceiptSHA256 && profiles[b.SizeProfile] == ""
		}):
			class = "seal"
		case event.Kind == dormantBirthAudit && event.Key == in.Original.ReceiptSHA256 && in.matchesOriginal(p, baseline):
			class = "dormant_pair"
		case event.Kind == tier1ActiveActivationAudit && seq == p.Original.RecordSequence && event.Key == p.Original.Spec.QualificationID:
			class = "activation"
		case event.Kind == "advisory_broker_policy_replaced" && event.Key == "" && seq < p.Original.RecordSequence:
			class = "initial_policy"
		case seq > p.Original.RecordSequence && (event.Kind == "commissioned_pool_enabled" || event.Kind == "admin_policy_change" || event.Kind == "advisory_broker_policy_replaced"):
			class = "policy"
			claimed[seq] = false
		case seq > p.Original.RecordSequence && event.Kind == "reconciliation_started" && event.Key == "":
			class = "barrier"
			opened++
		case seq > p.Original.RecordSequence && event.Kind == "guarded_inventory_host_empty" && opened > 0 && slices.ContainsFunc(p.Original.Spec.BirthScopes, func(b Tier1BirthScope) bool { return b.Scope.Host == event.Key }):
			class = "empty_host"
		case seq > p.Original.RecordSequence && event.Key == "" && (event.Kind == "reconciliation_completed" || event.Kind == "readiness_expired" || validGuardedInventoryHold(event.Kind)):
			class = "reader"
		case event.Kind == "tier1_authority_fenced" && p.Authority.Status == "fenced":
			class = "fence"
		default:
			r.hold("unknown_or_workload_audit")
		}
		v.AuditCounts[class]++
	}
	if rows.Close() != nil || rows.Err() != nil || len(profiles) != 0 || int64(len(events)) != p.LastAudit || opened != epoch || v.AuditCounts["migration"] != 32 || v.AuditCounts["seal"] != 2 || v.AuditCounts["activation"] != 1 || v.AuditCounts["initial_policy"] != 1 || v.AuditCounts["dormant_pair"] != 1 {
		r.hold("incomplete_audit_chain")
	}
	ops, e := tx.Query("SELECT operation_id,generation,role,caller_fingerprint,op_kind,request_digest,expected_sequence,state,response_json,response_hash,coalesce(audit_sequence,0),created_at,completed_at FROM tier1_writer_operations ORDER BY audit_sequence,operation_id LIMIT 65")
	if e != nil {
		r.hold("operations_missing")
		return r
	}
	revision := int64(1)
	used := 0
	for ops.Next() {
		var a historicalEdit
		if ops.Scan(&a.ID, &a.Generation, &a.Role, &a.Actor, &a.Kind, &a.Request, &a.Expected, &a.State, &a.Response, &a.Hash, &a.Sequence, &a.Created, &a.Completed) != nil || len(v.Operations) >= 64 {
			r.hold("operation_limit_or_format")
			break
		}
		history = fleetHash([]any{history, a})
		event := events[a.Sequence]
		_, stamp := time.Parse(time.RFC3339Nano, a.Created)
		valid := stamp == nil && a.Created == a.Completed && a.Role == "operator" && a.Generation == 1 && a.Actor == p.Original.Spec.OperatorClientLeaf && a.State == "committed" && a.Sequence > p.Original.RecordSequence && a.Sequence <= p.Authority.LastOperationSeq && nonZeroDigest(a.ID) && a.Expected >= 0 && a.Expected < a.Sequence && nonZeroDigest(a.Request) && a.Hash == evidenceDigest([]byte(a.Response)) && !claimed[a.Sequence]
		class := "unclassified"
		switch a.Kind {
		case "enable_commissioned_pool":
			var change FleetScopeChange
			e := json.Unmarshal([]byte(a.Response), &change)
			b, ok := pools[change.PoolID]
			valid = valid && e == nil && ok && event.Kind == "commissioned_pool_enabled" && event.Key == change.PoolID+" "+change.Reason && change.Host == b.Scope.Host && change.RepositoryID == b.Scope.RepositoryID && change.GroupID == b.Scope.GroupID && change.Revision == revision && change.MaxRunners > 0 && change.MaxRunners <= 1000000 && nonZeroDigest(change.Review) && fleetHash(change) == a.Request && a.Hash == a.Request && events[a.Sequence-1].Kind == "advisory_broker_policy_replaced" && !claimed[a.Sequence-1]
			claimed[a.Sequence-1] = true
			revision++
		case "mutate_host_policy":
			var edit struct {
				Actor  string          `json:"actor"`
				Before json.RawMessage `json:"before"`
				Change PolicyChange    `json:"change"`
			}
			e := json.Unmarshal([]byte(event.Key), &edit)
			_, ok := c.Hosts[edit.Change.Target]
			valid = valid && e == nil && ok && event.Kind == "admin_policy_change" && edit.Actor == "management-token" && a.Response == "{}" && edit.Change.RequestID == "" && slices.Contains([]string{"host_mode", "host_budget", "host_metadata", "host_fair_use", "host_fair_use_parent"}, edit.Change.Action) && fleetHash(edit.Change) == a.Request
		case "replace_broker_policy":
			draft, ok := in.Drafts[a.ID]
			hash := fleetHash(struct {
				BrokerPolicy
				Groups []ServerGroup `json:"groups"`
			}{draft, draft.Groups})
			valid = valid && ok && a.Response == "{}" && event.Kind == "advisory_broker_policy_replaced" && event.Key == "" && draft.Revision == revision && hash == a.Request && ValidateBrokerPolicy(draft) == nil && sameRebootScope(baseline, draft, true)
			revision++
			used++
		default:
			valid = false
		}
		if valid {
			class = a.Kind
			claimed[a.Sequence] = true
		} else {
			r.hold("unproved_operation")
		}
		v.Operations = append(v.Operations, RebootOperation{a.Sequence, class, fleetHash(a)})
	}
	if ops.Close() != nil || ops.Err() != nil || used != len(in.Drafts) || len(v.Operations) == 0 || v.Operations[len(v.Operations)-1].Sequence != p.Authority.LastOperationSeq {
		r.hold("operation_history_incomplete")
	}
	for _, ok := range claimed {
		if !ok {
			r.hold("unmatched_policy_audit")
		}
	}
	if policy.Revision != revision || !sameRebootScope(baseline, policy, false) {
		r.hold("policy_scope_changed")
	}
	v.History = history
	if len(r.Refusals) > 0 {
		r.Route = "hold"
	}
	return r
}
func sameRebootScope(base, p BrokerPolicy, allowOmitted bool) bool {
	if len(base.Groups) != 1 || len(p.Repositories) != 2 || len(p.Groups) != 1 && !(allowOmitted && p.Groups == nil) {
		return false
	}
	if len(p.Groups) == 1 {
		a, b := base.Groups[0], p.Groups[0]
		if a.ID != b.ID || b.ParentID != "" || !slices.Equal(a.Hosts, b.Hosts) || !slices.Equal(a.Pools, b.Pools) || !slices.Equal(a.Repositories, b.Repositories) {
			return false
		}
	}
	for _, r := range p.Repositories {
		if len(r.Pools) != 1 || r.Pools[0].MinPrepared != 0 || r.Pools[0].WarmIdle != 0 || !slices.ContainsFunc(base.Repositories, func(b BrokerRepositoryPolicy) bool { return b.ID == r.ID && b.Pools[0].ID == r.Pools[0].ID }) {
			return false
		}
	}
	return true
}

// Recover the reader pins and stock measurement from the archived
// initialization receipt. The ledger stores its domain-separated digest.
func (in RebootInput) matchesOriginal(p DIRRenewalPlan, baseline BrokerPolicy) bool {
	r := in.Original
	key := r.ReceiptSHA256
	r.ReceiptSHA256 = ""
	raw, e := json.Marshal(r)
	if e != nil || evidenceDigest(append([]byte(dormantBirthAudit+"\x00"), raw...)) != key || r.Lineage != p.Original.Spec.LineageID || r.Controller != p.Original.Spec.ControllerID || len(r.Lanes) != 2 || r.SavedRevision != 1 || r.Version != dormantBirthAudit || fleetHash(r.Policy) != fleetHash(baseline) {
		return false
	}
	if p.StockBinary != "" && p.StockBinary != r.StockExecutableSHA256 {
		return false
	}
	for _, l := range r.Lanes {
		id := l.BirthScope.Scope.PoolID
		old, ok := p.Original.Spec.PendingBirthScope(id)
		if !ok || fleetHash(old) != fleetHash(l.BirthScope) || old.SourceIdentity != r.StockSource {
			return false
		}
		if p.Readers != nil && p.Readers[id] != (RenewalInventoryPin{l.PhysicalEndpointSHA256, l.PhysicalServerSPKI}) {
			return false
		}
	}
	return r.Lanes[0].BirthScope.Scope.PoolID != r.Lanes[1].BirthScope.Scope.PoolID
}
