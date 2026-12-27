package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

var ErrExecutionPlan = errors.New("immutable admitted execution plan required")

// The execution plan is permanent, including after a never-dispatched cancellation.
const sqlitePlacementSchema = `
CREATE TABLE execution_plans (
 request_key TEXT PRIMARY KEY NOT NULL,
 payload TEXT NOT NULL CHECK(length(payload)<=16384),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 host_binding_sequence INTEGER NOT NULL REFERENCES audit(sequence),
 created_at TEXT NOT NULL
) STRICT;
CREATE TRIGGER execution_plans_immutable_update BEFORE UPDATE ON execution_plans
BEGIN SELECT RAISE(ABORT,'execution plans are immutable'); END;
CREATE TRIGGER execution_plans_immutable_delete BEFORE DELETE ON execution_plans
BEGIN SELECT RAISE(ABORT,'execution plans are immutable'); END;
PRAGMA user_version=7;
`

// ExecutionImage contains only trusted, nonsecret immutable execution settings.
// Bootstrap tokens, cloud-init, user data and credentials must NEVER be added.
type ExecutionImage struct {
	Controller  string   `json:"controller"`
	Name        string   `json:"name"`
	Flavor      string   `json:"flavor"`
	Image       string   `json:"image"`
	Fingerprint string   `json:"fingerprint"`
	Profiles    []string `json:"profiles"`
	Type        string   `json:"type"`
	Arch        string   `json:"arch"`
}

type PlacementRequest struct {
	Key       string
	Pool      string
	Resources Resources
	Execution ExecutionImage
	Hosts     []string
	Strategy  string // first_fit or least_runners, not a fairness guarantee
}

type ExecutionPlan struct {
	Request             Request        `json:"request"`
	Execution           ExecutionImage `json:"execution"`
	HostBindingSequence int64          `json:"host_binding_sequence"`
	CreatedAt           time.Time      `json:"created_at"`
	Replay              bool           `json:"-"`
}

func executionKey(image ExecutionImage, pool string) string {
	sum := sha256.Sum256([]byte(image.Controller + "\x00" + pool + "\x00" + image.Name))
	return hex.EncodeToString(sum[:])
}
func validExecution(image ExecutionImage, req Request) bool {
	if image.Flavor == "" || len(image.Flavor) > 256 || image.Image == "" || len(image.Image) > 256 || len(image.Profiles) > 16 || (image.Arch != "amd64" && image.Arch != "arm64") || executionKey(image, req.Pool) != req.Key {
		return false
	}
	return incusapi.ValidateSpec(incusapi.InstanceSpec{Name: image.Name, Type: image.Type, Profiles: image.Profiles, ImageFingerprint: image.Fingerprint, CPUMillis: req.Resources.CPU, RAMMiB: req.Resources.RAM, DiskMiB: req.Resources.Disk, UserData: "validation", ControllerID: image.Controller, PoolID: req.Pool, ReservationKey: req.Key}) == nil
}
func executionPlanRecord(tx *sql.Tx, key string) (ExecutionPlan, error) {
	var raw, hash, at string
	var seq int64
	if err := tx.QueryRow("SELECT payload,payload_hash,host_binding_sequence,created_at FROM execution_plans WHERE request_key=?", key).Scan(&raw, &hash, &seq, &at); err != nil {
		return ExecutionPlan{}, err
	}
	sum := sha256.Sum256([]byte(raw))
	if len(raw) > 16384 || hex.EncodeToString(sum[:]) != hash {
		return ExecutionPlan{}, ErrExecutionPlan
	}
	var p ExecutionPlan
	if json.Unmarshal([]byte(raw), &p) != nil || p.Request.Key != key || !validRequest(p.Request) || !validExecution(p.Execution, p.Request) || p.HostBindingSequence <= 0 || p.HostBindingSequence != seq || p.CreatedAt.IsZero() || p.CreatedAt.UTC().Format(time.RFC3339Nano) != at {
		return ExecutionPlan{}, ErrExecutionPlan
	}
	canonical, err := json.Marshal(p)
	if err != nil || string(canonical) != raw {
		return ExecutionPlan{}, ErrExecutionPlan
	}
	return p, nil
}
func (s *SQLiteStore) LookupExecutionPlan(ctx context.Context, key string) (ExecutionPlan, error) {
	var p ExecutionPlan
	err := s.readTransaction(ctx, func(tx *sql.Tx) error { var err error; p, err = executionPlanRecord(tx, key); return err })
	return p, err
}

// AdmitPlacement atomically selects and permanently records one host and its full
// execution plan. Replays return that original plan even after config changes.
// A plan is a reservation, never permission to repeat a physical create.
// Legacy reservations lacking plans cannot be reinterpreted or auto-imported.
func (s *SQLiteStore) AdmitPlacement(ctx context.Context, request PlacementRequest) (ExecutionPlan, error) {
	return s.admitPlacement(ctx, request, nil)
}

func (s *SQLiteStore) admitPlacement(ctx context.Context, request PlacementRequest, stock *stockProviderOrigin) (ExecutionPlan, error) {
	var result ExecutionPlan
	var outcome error
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var txErr error
		result, outcome, txErr = s.admitPlacementTx(tx, request, stock)
		return txErr
	})
	if err != nil {
		return ExecutionPlan{}, err
	}
	if outcome != nil {
		return ExecutionPlan{}, outcome
	}
	return result, nil
}

type placementGuard struct {
	validationOnly    bool
	dirAllocationKey  string
	pendingDirGrantID string
	check             func(Allocations, HostBinding, Request, *BrokerGrant) error
}

func (s *SQLiteStore) admitPlacementTx(tx *sql.Tx, request PlacementRequest, stock *stockProviderOrigin, guards ...placementGuard) (ExecutionPlan, error, error) {
	var result ExecutionPlan
	var outcome error
	config, ready, epoch, _, err := sqliteMetadata(tx)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	deny := func(reason string, denied error) (ExecutionPlan, error, error) {
		outcome = denied
		return ExecutionPlan{}, outcome, sqliteAudit(tx, reason, request.Key, s.now())
	}
	// Validate stable identity separately from mutable policy: exact identity replay
	// is allowed to retrieve its old plan, never replace it with current defaults.
	if request.Key != executionKey(request.Execution, request.Pool) || !bindingName(request.Execution.Controller) || !bindingName(request.Execution.Name) || !bindingName(request.Pool) {
		return deny("placement_denied_identity", ErrExecutionPlan)
	}
	if len(guards) == 0 && s.ActiveTier1WriterBound() && s.writerAuthorityID != "" {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil {
			return ExecutionPlan{}, nil, err
		}
		if act.Spec.GuardsDirPool(request.Pool) {
			return deny("placement_denied_guarded_dir_scope", ErrGuardedDirLifecycle)
		}
	}
	if _, err := cancellationRecord(tx, request.Key); err == nil {
		return deny("placement_denied_cancelled", ErrCancelled)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ExecutionPlan{}, nil, err
	}
	reservations, err := sqliteReservations(tx)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	if p, err := executionPlanRecord(tx, request.Key); err == nil {
		if len(guards) == 0 {
			linked, err := guardedDirRequestLinked(tx, request.Key, "")
			if err != nil || linked {
				return deny("placement_denied_guarded_dir_original", ErrGuardedDirLifecycle)
			}
		}
		if p.Execution.Controller != request.Execution.Controller || p.Execution.Name != request.Execution.Name || p.Request.Pool != request.Pool {
			return deny("placement_denied_identity_conflict", ErrConflict)
		}
		r, exists := reservations[request.Key]
		if !exists || r.Request != p.Request {
			return deny("placement_denied_missing_charge", ErrExecutionPlan)
		}
		if err := checkStockProviderOrigin(tx, p, stock); err != nil {
			return deny("placement_denied_origin", err)
		}
		p.Replay = true
		result = p
		return result, nil, sqliteAudit(tx, "placement_replayed", request.Key, s.now())
	} else if !errors.Is(err, sql.ErrNoRows) {
		return ExecutionPlan{}, nil, err
	}
	if _, exists := reservations[request.Key]; exists {
		return deny("placement_denied_legacy_plan", ErrExecutionPlan)
	}
	if stock != nil {
		if err := s.requireBrokerAuthority(tx); err != nil {
			return ExecutionPlan{}, nil, err
		}
	}
	if len(request.Hosts) == 0 || len(request.Hosts) > 128 || (request.Strategy != "first_fit" && request.Strategy != "least_runners") {
		return deny("placement_denied_policy", ErrExecutionPlan)
	}
	prototype := Request{Key: request.Key, Pool: request.Pool, Host: request.Hosts[0], Resources: request.Resources}
	if !validRequest(prototype) || !validExecution(request.Execution, prototype) {
		return deny("placement_denied_policy", ErrExecutionPlan)
	}
	if !ready || epoch == int64(1<<63-1) {
		return deny("placement_denied_reconciliation", ErrReconciliation)
	}
	now := s.now()
	if !sqliteObservationsFresh(config, now) {
		if _, err := tx.Exec("UPDATE metadata SET ready=0,nonce='' WHERE id=1"); err != nil {
			return ExecutionPlan{}, nil, err
		}
		return deny("placement_denied_freshness", ErrReconciliation)
	}
	pool, ok := config.Pools[request.Pool]
	if !ok {
		return deny("placement_denied_pool", ErrDenied)
	}
	inventory, err := sqliteInventory(tx)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	for _, resource := range inventory {
		if resource.ID == request.Execution.Name {
			return deny("placement_denied_existing_name", ErrConflict)
		}
	}
	released, err := sqliteReleasedKeys(tx)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}

	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	shared, err := s.readSharedAdmission(tx, policy, allocated)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	var stockGrant *BrokerGrant
	var pendingDirGrantID string
	if stock != nil {
		var dirAllocationKey string
		if len(guards) != 0 {
			dirAllocationKey = guards[0].dirAllocationKey
			pendingDirGrantID = guards[0].pendingDirGrantID
		}
		selectedGrant, err := selectStockGrant(tx, request, stock.Authority, now, config, allocated, shared, dirAllocationKey, pendingDirGrantID)
		if err != nil {
			return deny("placement_denied_broker_grant", err)
		}
		if s.ActiveTier1WriterBound() {
			act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
			if err != nil {
				return ExecutionPlan{}, nil, err
			}
			approved := false
			for _, scope := range act.Spec.Scopes {
				if scope.Authority == stock.Authority && scope.Host == selectedGrant.Spec.Host && shared.matchesTier1Scope(scope) {
					approved = true
					break
				}
			}
			if !approved {
				return deny("placement_denied_tier1_scope", ErrTier1NotActivated)
			}
		}
		if len(guards) == 0 {
			linked, err := guardedDirRequestLinked(tx, request.Key, selectedGrant.ID)
			if err != nil || linked {
				return deny("placement_denied_guarded_dir_grant", ErrGuardedDirLifecycle)
			}
		}
		stockGrant = &selectedGrant
		// Replace exactly one existing grant charge, never add a second or
		// ignore other unused grants. Rollback retains it on any later error.
		if n := heavyCharge(config.Hosts[stockGrant.Spec.Host], stockGrant.Spec.Resources); n > 0 {
			allocated.Heavy[stockGrant.Spec.Host] -= n
		}
		allocated.Global = subtractGrant(allocated.Global, stockGrant.Spec.Resources)
		allocated.Hosts[stockGrant.Spec.Host] = subtractGrant(allocated.Hosts[stockGrant.Spec.Host], stockGrant.Spec.Resources)
		allocated.Pools[request.Pool] = subtractGrant(allocated.Pools[request.Pool], stockGrant.Spec.Resources)
		byPool := allocated.HostPools[stockGrant.Spec.Host]
		byPool[request.Pool] = subtractGrant(byPool[request.Pool], stockGrant.Spec.Resources)
		request.Hosts = []string{stockGrant.Spec.Host}
	}
	if stock == nil && (!shared.permitsCharge(request.Pool, request.Resources, request.Resources.Runners, allocated.Pools[request.Pool].Runners) ||
		!shared.permitsExecution(request.Pool, request.Execution, nil)) {
		return deny("placement_denied_shared_policy", ErrDenied)
	}
	if !fits(allocated.Global, request.Resources, config.Global) || !fits(allocated.Pools[request.Pool], request.Resources, pool.Budget) {
		return deny("placement_denied_capacity", ErrDenied)
	}
	ids := append([]string(nil), request.Hosts...)
	sort.Strings(ids)
	bindings, err := sqliteHostBindings(tx, config)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	bindings, err = poolNativeBindings(tx, request.Pool, bindings)
	if err != nil {
		return ExecutionPlan{}, nil, err
	}
	selected := ""
	selectedRestricted := false
	for i, id := range ids {
		if i > 0 && ids[i-1] == id {
			return deny("placement_denied_duplicate_host", ErrExecutionPlan)
		}
		host, exists := config.Hosts[id]
		if !exists {
			return deny("placement_denied_unknown_host", ErrExecutionPlan)
		}
		status := fairStatus(tx, config, id, now)
		restricted := host.FairUse.Active() && (host.FairUse.Shared || (host.FairUse.Mode == "redirect" || host.FairUse.Mode == "enforce") && status.Warning)
		if !host.FairUse.AllowsPool(status, request.Pool) || !contains(pool.Hosts, id) || host.Mode != "enabled" || !host.Healthy || !allocated.fitsHeavy(id, host, request.Resources) || !fits(allocated.Hosts[id], request.Resources, host.Budget) {
			continue
		}
		if binding, ok := bindings[id]; !ok || binding.Sequence <= 0 || !shared.permitsGroup(request.Pool, id, allocated, request.Resources) || !shared.permitsHost(request.Pool, id, binding.Sequence, config) {
			continue
		}
		if selected == "" || selectedRestricted && !restricted || (restricted == selectedRestricted && request.Strategy == "least_runners" && allocated.Hosts[id].Runners < allocated.Hosts[selected].Runners) {
			selected = id
			selectedRestricted = restricted
		}
	}
	if selected == "" {
		return deny("placement_denied_no_host", ErrDenied)
	}
	req := prototype
	req.Host = selected
	for _, guard := range guards {
		if err := guard.check(allocated, bindings[selected], req, stockGrant); err != nil {
			return deny("placement_denied_guard", err)
		}
	}
	result = ExecutionPlan{Request: req, Execution: request.Execution, HostBindingSequence: bindings[selected].Sequence, CreatedAt: now.UTC()}
	result.Execution.Profiles = append([]string(nil), request.Execution.Profiles...)
	if len(guards) == 1 && guards[0].validationOnly {
		return result, nil, nil
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > 16384 {
		return ExecutionPlan{}, nil, ErrExecutionPlan
	}
	sum := sha256.Sum256(raw)
	if _, err := tx.Exec("INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version) VALUES(?,?,?,?,?,?,?,? ,?,27)", req.Key, req.Pool, req.Host, req.Resources.CPU, req.Resources.RAM, req.Resources.Disk, req.Resources.Runners, "creating", result.CreatedAt.Format(time.RFC3339Nano)); err != nil {
		return ExecutionPlan{}, nil, err
	}
	if _, err := tx.Exec("INSERT INTO execution_plans(request_key,payload,payload_hash,host_binding_sequence,created_at) VALUES(?,?,?,?,?)", req.Key, string(raw), hex.EncodeToString(sum[:]), result.HostBindingSequence, result.CreatedAt.Format(time.RFC3339Nano)); err != nil {
		return ExecutionPlan{}, nil, err
	}

	if stockGrant != nil {
		changed, err := tx.Exec("UPDATE broker_grants SET state='consumed',request_key=? WHERE grant_id=? AND state='unused'", req.Key, stockGrant.ID)
		if err != nil {
			return ExecutionPlan{}, nil, err
		}
		n, err := changed.RowsAffected()
		if err != nil || n != 1 {
			return ExecutionPlan{}, nil, ErrBrokerGrant
		}
		if err := sqliteAudit(tx, "broker_grant_consumed", stockGrant.ID, now); err != nil {
			return ExecutionPlan{}, nil, err
		}
	}
	if stock != nil {
		if err := insertStockProviderOrigin(tx, result, *stock, now); err != nil {
			return ExecutionPlan{}, nil, err
		}
	}
	if err := sqliteAudit(tx, "placement_reserved", req.Key, now); err != nil {
		return ExecutionPlan{}, nil, err
	}
	if stockGrant != nil {
		last := s.now()
		if last.Before(now) || !stockGrant.redeemableAt(last, stockGrant.ID == pendingDirGrantID) || !sqliteObservationsFresh(config, last) {
			return ExecutionPlan{}, nil, ErrReconciliation
		}
	}
	return result, nil, nil
}

// sqliteCheckExecutionPlans validates whitelisted immutable plans on an isolated
// export. Every plan must retain its original charge OR exact cancellation,
// binding sequence and (when present) matching dispatch provenance.
func sqliteCheckExecutionPlans(ctx context.Context, s *SQLiteStore) error {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query("SELECT request_key FROM execution_plans")
		if err != nil {
			return err
		}
		keys := []string{}
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				rows.Close()
				return err
			}
			keys = append(keys, key)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		for _, key := range keys {
			p, err := executionPlanRecord(tx, key)
			if err != nil {
				return err
			}
			binding, err := birthRouteHostBindingTx(tx, p.Request.Pool, p.Request.Host)
			if err != nil || binding.Sequence != p.HostBindingSequence {
				return ErrExecutionPlan
			}
			if r, exists := reservations[key]; exists {
				if r.Request != p.Request {
					return ErrExecutionPlan
				}
			} else {
				cancelled, err := cancellationRecord(tx, key)
				if err != nil || cancelled.Request != p.Request {
					return ErrExecutionPlan
				}
			}
			if d, _, err := dispatchRecord(tx, key); err == nil {
				if d.HostBindingSequence != p.HostBindingSequence {
					return ErrExecutionPlan
				}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		return nil
	})
}

// Counts are presentation only. Authorization always uses the complete indexed
// immutable plan/request/binding comparison, never these totals.
func sqliteExecutionPlanCounts(tx *sql.Tx) (int64, int64, error) {
	var total, unplanned int64
	if err := tx.QueryRow("SELECT COUNT(*) FROM execution_plans").Scan(&total); err != nil {
		return 0, 0, err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM reservations r LEFT JOIN execution_plans p ON p.request_key=r.request_key WHERE p.request_key IS NULL").Scan(&unplanned); err != nil {
		return 0, 0, err
	}
	return total, unplanned, nil
}
