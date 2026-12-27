package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrPolicyConflict = errors.New("policy changed; refresh before retrying")
var ErrHostActivation = errors.New("host placement prerequisites are unavailable")
var ErrHostDraftRemoval = errors.New("disabled server draft still has a binding or retained state")
var ErrPoolDetachBlocked = errors.New("pool host detach requires stopped, uncharged capacity with no immutable route binding")
var ErrHostDecommissionBlocked = errors.New("server decommission blocked by active runners, charges, links, or mode")

// PolicyChange edits existing ledger policy, operator host metadata, and safe
// controller decommission/draft removal. It never contacts Garm or destroys
// host infrastructure.
type PolicyChange struct {
	Parent       string        `json:"parent,omitempty"`
	FairUse      *FairUse      `json:"fair_use,omitempty"`
	RequestID    string        `json:"request_id,omitempty"`
	Revision     string        `json:"revision"`
	Action       string        `json:"action"`
	Target       string        `json:"target"`
	Host         string        `json:"host,omitempty"`
	Budget       *Resources    `json:"budget,omitempty"`
	CPUCapMillis *int64        `json:"cpu_cap_millis,omitempty"`
	Mode         string        `json:"mode,omitempty"`
	Metadata     *HostMetadata `json:"metadata,omitempty"`
	Reason       string        `json:"reason"`
}

// PolicyRevision excludes health observations, so periodic reconciliation does
// not invalidate an operator's unchanged policy view. All managed policy fields
// participate; JSON sorts map keys. Revision comparison happens inside the writer
// transaction, not in the HTTP handler.
func PolicyRevision(config Config) string {
	type hostPolicy struct {
		Parent       string        `json:"parent,omitempty"`
		Override     bool          `json:"override,omitempty"`
		FairUse      *FairUse      `json:"fair_use,omitempty"`
		Budget       Resources     `json:"budget"`
		Mode         string        `json:"mode"`
		CPUCapMillis int64         `json:"cpu_cap_millis,omitempty"`
		Metadata     *HostMetadata `json:"metadata,omitempty"`
	}
	type policy struct {
		Templates map[string]FairUse `json:"templates,omitempty"`
		Global    Resources
		Hosts     map[string]hostPolicy
		Pools     map[string]Pool
		MaxAge    int64
	}
	value := policy{config.FairUseTemplates, config.Global, map[string]hostPolicy{}, config.Pools, int64(config.MaxObservationAge)}
	for id, host := range config.Hosts {
		value.Hosts[id] = hostPolicy{host.FairUseParent, host.FairUseOverride, host.FairUse, host.Budget, host.Mode, host.CPUCapMillis, host.Metadata}
	}
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validAdminText(value string, max int) bool {
	if strings.TrimSpace(value) == "" || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ApplyPolicyChange serializes configuration, readiness and the durable audit in
// one BEGIN IMMEDIATE transaction shared with admission. Lowering a budget below
// charged allocation is allowed, but blocks further claims, never frees charges.
// Every effective edit closes readiness and invalidates any collector fence.
func (s *SQLiteStore) ApplyPolicyChange(ctx context.Context, change PolicyChange) error {
	return s.applyPolicyChange(ctx, change, false, false)
}

// ApplyAdminPolicyChange restricts browser activation to configured placement
// candidates with a verified daemon binding and a fresh reconciled inventory.
// A successful change still requires a new reconciliation before admission.
func (s *SQLiteStore) ApplyAdminPolicyChange(ctx context.Context, change PolicyChange, provisioning bool) error {
	return s.applyPolicyChange(ctx, change, true, provisioning)
}

func (s *SQLiteStore) applyPolicyChange(ctx context.Context, change PolicyChange, managed, provisioning bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		return s.applyPolicyChangeTx(ctx, tx, change, managed, provisioning, nil)
	})
}

func (s *SQLiteStore) applyPolicyChangeTx(ctx context.Context, tx *sql.Tx, change PolicyChange, managed, provisioning bool, activeWriter *Tier1ActivationSpec) error {
	if activeWriter != nil && (change.Action == "host_mode" || change.Action == "host_decommission") {
		m, e := latestMaintenance(tx)
		if e != nil || m.active() && slices.Contains(m.Hosts, change.Target) {
			return ErrDenied
		}
	}
	return s.applyReviewedChange(ctx, tx, change, managed, provisioning, activeWriter)
}
func (s *SQLiteStore) applyReviewedChange(ctx context.Context, tx *sql.Tx, change PolicyChange, managed, provisioning bool, activeWriter *Tier1ActivationSpec) error {
	if change.RequestID != "" && (!managed || !ValidOnboardingRequestID(change.RequestID)) {
		return ErrDenied
	}
	if change.Action != "pool_detach_host" && change.Host != "" {
		return ErrDenied
	}
	if len(change.Revision) != 64 || !validAdminText(change.Reason, 256) || len(change.Target) > 256 || (change.Target != "" && !validAdminText(change.Target, 256)) {
		return ErrDenied
	}

	config, ready, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
	}
	before := PolicyRevision(config)
	if change.Revision != before {
		return ErrPolicyConflict
	}
	if change.FairUse != nil && change.Action != "host_fair_use" && change.Action != "fair_use_template" || change.Parent != "" && change.Action != "host_fair_use_parent" && change.Action != "fair_use_template" {
		return ErrDenied
	}
	var old any
	switch change.Action {
	case "host_fair_use", "host_fair_use_parent", "fair_use_template":
		if !managed {
			return ErrDenied
		}
		old, err = editFairUse(&config, change, activeWriter)
		if err != nil {
			return err
		}
	case "global_budget":
		if change.Target != "" || change.Budget == nil || change.Mode != "" || change.CPUCapMillis != nil || change.Metadata != nil {
			return ErrDenied
		}
		old = config.Global
		config.Global = *change.Budget
	case "host_budget", "host_mode":
		host, ok := config.Hosts[change.Target]
		if !ok || change.Metadata != nil {
			return ErrDenied
		}
		if change.Action == "host_budget" {
			if change.Budget == nil || change.Mode != "" {
				return ErrDenied
			}
			if change.CPUCapMillis != nil {
				// The cap is display-only today, but it must never exceed the
				// host CPU budget it annotates. Zero clears the cap.
				if *change.CPUCapMillis < 0 || (*change.CPUCapMillis > 0 && *change.CPUCapMillis > change.Budget.CPU) {
					return ErrDenied
				}
				host.CPUCapMillis = *change.CPUCapMillis
			}
			old = host.Budget
			host.Budget = *change.Budget
		} else {
			if change.Budget != nil || change.CPUCapMillis != nil || (change.Mode != "enabled" && change.Mode != "disabled" && change.Mode != "draining") {
				return ErrDenied
			}
			if managed && change.Mode == "enabled" && host.Mode != "enabled" {
				if err := s.checkHostActivation(tx, config, change.Target, ready && provisioning); err != nil {
					return err
				}
			}
			old = host.Mode
			host.Mode = change.Mode
		}
		config.Hosts[change.Target] = host
	case "host_metadata":
		host, ok := config.Hosts[change.Target]
		if !ok || change.Budget != nil || change.CPUCapMillis != nil || change.Mode != "" || change.Metadata == nil {
			return ErrDenied
		}
		normalized, ok := normalizeHostMetadata(change.Metadata)
		if !ok {
			return ErrDenied
		}
		old = host.Metadata
		host.Metadata = normalized
		config.Hosts[change.Target] = host
	case "host_decommission":
		if change.Budget != nil || change.CPUCapMillis != nil || change.Mode != "" || change.Metadata != nil {
			return ErrDenied
		}
		host, exists := config.Hosts[change.Target]
		if !exists {
			return ErrDenied
		}
		if err := s.decommissionHostTx(ctx, tx, config, change.Target, change.Reason); err != nil {
			return err
		}
		old = host
		delete(config.Hosts, change.Target)
	case "host_draft_remove":
		if change.Budget != nil || change.CPUCapMillis != nil || change.Mode != "" || change.Metadata != nil {
			return ErrDenied
		}
		host, exists := config.Hosts[change.Target]
		if !managed || provisioning || !exists || host.Mode != "disabled" || host.Healthy ||
			len(config.Hosts) <= 1 || hostHasPool(config, change.Target) {
			return ErrHostDraftRemoval
		}
		if err := checkHostDraftRemoval(tx, change.Target); err != nil {
			return err
		}
		old = host
		delete(config.Hosts, change.Target)
		if err := sqliteAudit(tx, "host_draft_removed", change.Target, s.now()); err != nil {
			return err
		}
	case "pool_detach_host":
		if !managed || !validHostID(change.Host) || change.Mode != "" || change.Budget != nil || change.CPUCapMillis != nil || change.Metadata != nil {
			return ErrDenied
		}
		pool, ok := config.Pools[change.Target]
		host, enrolled := config.Hosts[change.Host]
		if !ok || !enrolled || !slices.Contains(pool.Hosts, change.Host) {
			return ErrDenied
		}
		if len(pool.Hosts) == 1 || (host.Mode != "disabled" && host.Mode != "draining") {
			return ErrPoolDetachBlocked
		}
		if err := checkPoolHostDetach(ctx, tx, change.Target, change.Host); err != nil {
			return err
		}
		old = pool.Hosts
		pool.Hosts = slices.DeleteFunc(slices.Clone(pool.Hosts), func(host string) bool { return host == change.Host })
		config.Pools[change.Target] = pool
	case "pool_budget":
		pool, ok := config.Pools[change.Target]
		if !ok || change.Mode != "" || change.Budget == nil || change.CPUCapMillis != nil || change.Metadata != nil {
			return ErrDenied
		}
		old = pool.Budget
		pool.Budget = *change.Budget
		config.Pools[change.Target] = pool
	default:
		return ErrDenied
	}
	if change.Budget != nil && (change.Budget.CPU > 9007199254740991 || change.Budget.RAM > 9007199254740991 || change.Budget.Disk > 9007199254740991 || change.Budget.Runners > 9007199254740991) {
		return ErrDenied
	}
	if validateConfig(config) != nil {
		return ErrDenied
	}
	after := PolicyRevision(config)
	if err := recordPolicyChangeReceipt(tx, change, after, s.now()); err != nil {
		return err
	}
	if after == before {
		return nil
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}
	update := "UPDATE metadata SET config=?,ready=0,nonce='',began_at='' WHERE id=1"
	if activeWriter != nil {
		// Fleet changes only affect the configured limits and modes of already
		// commissioned hosts. Prior authoritative observations remain attributable
		// to the same resources; never promote stale/unready state to ready.
		update = "UPDATE metadata SET config=?,nonce='',began_at='' WHERE id=1"
		if change.Action == "host_metadata" {
			update = "UPDATE metadata SET config=? WHERE id=1"
		}
	}
	if _, err = tx.Exec(update, encoded); err != nil {
		return err
	}
	audit, err := json.Marshal(struct {
		Actor  string       `json:"actor"`
		Before any          `json:"before"`
		Change PolicyChange `json:"change"`
	}{"management-token", old, change})
	if err != nil {
		return err
	}
	return sqliteAudit(tx, "admin_policy_change", string(audit), s.now())
}

func (s *SQLiteStore) checkHostActivation(tx *sql.Tx, config Config, id string, ready bool) error {
	host := config.Hosts[id]
	age := s.now().Sub(host.ObservedAt)
	if !ready || !host.Healthy || age < 0 || age > config.MaxObservationAge ||
		host.Budget.CPU <= 0 || host.Budget.RAM <= 0 || host.Budget.Runners <= 0 {
		return ErrHostActivation
	}
	bindings, err := sqliteHostBindings(tx, config)
	if err != nil {
		return err
	}
	if _, ok := bindings[id]; !ok {
		allowed, err := s.pendingGuardedInventoryCanEnable(tx, id)
		if err != nil {
			return err
		}
		if !allowed || host.Budget.Disk <= 0 || !hostHasPool(config, id) {
			return ErrHostActivation
		}
		return nil
	}
	// Older discovery writes replaced Healthy and ObservedAt without a new
	// bounded inventory. Only a later completed reconciliation supersedes
	// that persisted state, including across a close and reopen.
	const current = `SELECT NOT EXISTS(SELECT 1 FROM host_binding_history_exclusions WHERE host=:host)
		AND EXISTS(SELECT 1 FROM audit WHERE kind='reconciliation_completed' AND sequence >
			(SELECT COALESCE(max(sequence),0) FROM audit WHERE kind='host_detected' AND request_key=:host))`
	var authoritative bool
	if err := tx.QueryRow(current, sql.Named("host", id)).Scan(&authoritative); err != nil {
		return err
	}
	if !authoritative {
		return ErrHostActivation
	}
	if !hostHasPool(config, id) {
		return ErrHostActivation
	}
	return nil
}

func hostHasPool(config Config, id string) bool {
	for _, pool := range config.Pools {
		if contains(pool.Hosts, id) {
			return true
		}
	}
	return false
}

// Require a consumed discovery review and no retained state associated with
// the draft. Bindings and immutable enrollment history survive lifecycle edits.
func checkHostDraftRemoval(tx *sql.Tx, id string) error {
	const query = `SELECT EXISTS(SELECT 1 FROM onboarding_reviews WHERE consumed_by=:host),
		EXISTS(
			SELECT 1 FROM host_bindings WHERE host=:host
			UNION ALL SELECT 1 FROM host_binding_history_exclusions WHERE host=:host
			UNION ALL SELECT 1 FROM reservations WHERE host=:host
			UNION ALL SELECT 1 FROM inventory WHERE host=:host
			UNION ALL SELECT 1 FROM native_domain_bindings WHERE host=:host
			UNION ALL SELECT 1 FROM native_domain_overheads WHERE host=:host
			UNION ALL SELECT 1 FROM native_artifact_overheads WHERE host=:host
			UNION ALL SELECT 1 FROM runner_mixes WHERE host=:host
			UNION ALL SELECT 1 FROM usage_samples WHERE host=:host
			UNION ALL SELECT 1 FROM audit WHERE kind IN ('host_detected','host_totals_observed','host_draft_removed') AND request_key=:host
		)`
	var discovery, retained bool
	if err := tx.QueryRow(query, sql.Named("host", id)).Scan(&discovery, &retained); err != nil {
		return err
	}
	if !discovery || retained {
		return ErrHostDraftRemoval
	}
	return nil
}

func checkPoolHostDetach(ctx context.Context, tx *sql.Tx, pool, host string) error {
	var held bool
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM reservations r LEFT JOIN releases x USING(request_key) WHERE r.pool=? AND r.host=? AND x.request_key IS NULL) OR
		EXISTS(SELECT 1 FROM inventory WHERE host=? AND pool=?) OR
		EXISTS(SELECT 1 FROM pool_routes WHERE pool_id=?)`, pool, host, host, pool, pool).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrPoolDetachBlocked
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	for _, domain := range profiles[pool].Domains {
		if domain.Host == host {
			return ErrPoolDetachBlocked
		}
	}
	grants, err := sqliteBrokerGrants(tx)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		if grant.State == "unused" && grant.Spec.Host == host && grant.Spec.Authority.PoolID == pool {
			return ErrPoolDetachBlocked
		}
	}
	return nil
}
