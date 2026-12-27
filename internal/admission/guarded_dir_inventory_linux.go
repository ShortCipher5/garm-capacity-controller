//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	GuardedInventorySourceMissing = "guarded_inventory_source_missing"
	GuardedInventoryStockHeld     = "guarded_inventory_stock_incomplete"
	GuardedInventoryPhysicalHeld  = "guarded_inventory_physical_incomplete"
	GuardedInventoryIdentityHeld  = "guarded_inventory_identity_mismatch"
)

const guardedInventoryLimit = 10000

type GuardedDirInventory struct {
	StockSource     string
	StockObservedAt time.Time
	Stock           []GuardedDirInventoryStock
	Hosts           []GuardedDirInventoryHost
}

type GuardedDirInventoryStock struct {
	Pool, Provider, Name, RowID, Handle string
	PendingWithoutProvider              bool
	AgentID                             int64
}

type GuardedDirInventoryHost = dirinventory.Observation
type GuardedDirInventoryGeneration = dirinventory.Generation

func validGuardedInventoryHold(reason string) bool {
	switch reason {
	case GuardedInventorySourceMissing, GuardedInventoryStockHeld, GuardedInventoryPhysicalHeld, GuardedInventoryIdentityHeld:
		return true
	}
	return false
}

func (s *SQLiteStore) RecordGuardedInventoryHold(ctx context.Context, fence Fence, reason string) error {
	if !s.ActiveTier1WriterBound() || !validGuardedInventoryHold(reason) {
		return ErrTier1WriterAuthority
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		_, ready, epoch, nonce, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if ready || epoch != fence.Epoch || nonce == "" || nonce != fence.Nonce {
			return ErrFence
		}
		return sqliteAudit(tx, reason, "", s.now())
	})
}

func guardedInventoryHold(tx *sql.Tx) (string, error) {
	var kind string
	err := tx.QueryRow(`SELECT kind FROM audit WHERE kind IN (
 'guarded_inventory_source_missing','guarded_inventory_stock_incomplete','guarded_inventory_physical_incomplete',
 'guarded_inventory_identity_mismatch','reconciliation_completed','readiness_expired') ORDER BY sequence DESC LIMIT 1`).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !validGuardedInventoryHold(kind) {
		return "", nil
	}
	return kind, err
}

// CompleteGuardedDirInventory rechecks the observed inventory against the
// current activation and originals under the same transaction that opens the
// barrier. Source data is supplied only by the writer's internal collectors.
func (s *SQLiteStore) CompleteGuardedDirInventory(ctx context.Context, fence Fence, in GuardedDirInventory) error {
	if !s.ActiveTier1WriterBound() {
		return ErrTier1WriterAuthority
	}
	return s.completeReconciliation(ctx, fence, func(tx *sql.Tx, config Config, now time.Time) (InventorySnapshot, error) {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return InventorySnapshot{}, err
		}
		return joinGuardedDirInventory(tx, config, now, act, in)
	})
}

type guardedInventoryScope struct {
	Tier1ScopePin
	source, hostIdentity, boot string
}

func guardedInventoryScopes(spec Tier1ActivationSpec) map[string]guardedInventoryScope {
	scopes := make(map[string]guardedInventoryScope, len(spec.Scopes)+len(spec.BirthScopes))
	for _, s := range spec.Scopes {
		if spec.IsPoolDetached(s.PoolID) {
			continue
		}
		scopes[s.PoolID] = guardedInventoryScope{Tier1ScopePin: s}
	}
	for _, b := range spec.BirthScopes {
		s := b.Scope
		if spec.IsPoolDetached(s.PoolID) {
			continue
		}
		scopes[s.PoolID] = guardedInventoryScope{
			Tier1ScopePin: Tier1ScopePin{Host: s.Host, PoolID: s.PoolID, RepositoryID: s.RepositoryID, GroupID: s.GroupID,
				Authority: b.Authority, StorageBackend: nativeidentity.DirStorageBackend},
			source: b.SourceIdentity, hostIdentity: s.HostIdentitySHA256, boot: b.BootID,
		}
	}
	return scopes
}

func joinGuardedDirInventory(tx *sql.Tx, config Config, now time.Time, act Tier1ActivationRecord, in GuardedDirInventory) (InventorySnapshot, error) {
	var out InventorySnapshot
	scopes := guardedInventoryScopes(act.Spec)
	if !nonZeroDigest(in.StockSource) || in.StockObservedAt.IsZero() || in.StockObservedAt.After(now) ||
		now.Sub(in.StockObservedAt) > config.MaxObservationAge || in.Stock == nil || len(in.Stock) > guardedInventoryLimit || len(in.Hosts) != len(config.Hosts) || len(scopes) == 0 {
		return out, ErrReconciliation
	}
	hostScopes := map[string]guardedInventoryScope{}
	for _, scope := range scopes {
		if scope.StorageBackend != nativeidentity.DirStorageBackend || scope.source != "" && scope.source != in.StockSource {
			return out, ErrReconciliation
		}
		if old, exists := hostScopes[scope.Host]; exists && (old.boot != scope.boot || old.hostIdentity != scope.hostIdentity) {
			return out, ErrReconciliation
		}
		hostScopes[scope.Host] = scope
	}
	if len(hostScopes) != len(config.Hosts) {
		return out, ErrReconciliation
	}

	generated := map[string]bool{}
	seenHosts := map[string]bool{}
	seenNames := map[string]bool{}
	for _, host := range in.Hosts {
		scope, allowed := hostScopes[host.Host]
		if !allowed || seenHosts[host.Host] || !host.Complete() ||
			scope.hostIdentity != "" && scope.hostIdentity != host.HostIdentitySHA256 || scope.boot != "" && scope.boot != host.BootID ||
			host.ObservedAt.IsZero() || host.ObservedAt.After(now) || now.Sub(host.ObservedAt) > config.MaxObservationAge {
			return out, ErrReconciliation
		}
		seenHosts[host.Host] = true
		for _, generation := range host.Generations {
			a := generation.Allocation
			match, exists := scopes[a.GARMPoolID]
			// The physical collector retains the last retired generation of
			// each pool on a shared host. Only an immutable historical scope
			// can explain it. verifyGuardedDirGeneration below still requires
			// the exact charge, deletion and release for that allocation.
			if !exists && generation.State == "retired" && act.Spec.IsPoolDetached(a.GARMPoolID) {
				for _, historical := range act.Spec.Scopes {
					if historical.PoolID == a.GARMPoolID && historical.StorageBackend == nativeidentity.DirStorageBackend {
						match, exists = guardedInventoryScope{Tier1ScopePin: historical}, true
						break
					}
				}
			}
			if !a.Valid() || !a.Staged() || a.StorageLayout != nativeidentity.DirCapsuleLayout || a.Host != host.Host || a.BootID != host.BootID ||
				!exists || a.Host != match.Host || a.RepositoryID != match.RepositoryID || a.GroupID != match.GroupID || a.Controller != act.Spec.ControllerID ||
				generated[a.Digest()] || !completeGuardedDirGeneration(generation) {
				return out, ErrReconciliation
			}
			generated[a.Digest()] = true
			if err := verifyGuardedDirGeneration(tx, a, generation); err != nil {
				return out, err
			}
			for _, instance := range generation.Instances {
				if seenNames[instance.Name] {
					return out, ErrReconciliation
				}
				seenNames[instance.Name] = true
			}
		}
		out.Hosts = append(out.Hosts, HostObservation{Host: host.Host, ObservedAt: minInventoryOccurrence(host.ObservedAt, in.StockObservedAt),
			Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
	}
	if err := verifyAttachedDirInventory(tx, act.Spec.ControllerID, scopes, generated); err != nil {
		return out, err
	}
	if err := verifyObservedGuardedDirCharges(tx, generated); err != nil {
		return out, err
	}
	if err := verifyGuardedDirStockRows(tx, act, scopes, in.Stock, in.StockSource); err != nil {
		return out, err
	}
	if err := observeMaintenanceStock(tx, now, scopes, in); err != nil {
		return out, err
	}
	for _, host := range in.Hosts {
		if len(host.Generations) == 0 {
			if err := sqliteAudit(tx, "guarded_inventory_host_empty", host.Host, now); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// A prospective host has no native binding until its first allocation is
// promoted. Only the exact empty physical observation from the current
// reconciliation can enable its policy mode before that first generation.
func (s *SQLiteStore) pendingGuardedInventoryCanEnable(tx *sql.Tx, host string) (bool, error) {
	if !s.ActiveTier1WriterBound() {
		return false, nil
	}
	active, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if err != nil {
		return false, err
	}
	pending := false
	for _, birth := range active.Spec.BirthScopes {
		if birth.Scope.Host == host {
			_, pending = active.Spec.PendingBirthScope(birth.Scope.PoolID)
			if pending {
				break
			}
		}
	}
	if !pending {
		return false, nil
	}
	var allowed bool
	err = tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM host_binding_history_exclusions WHERE host=:host)
 AND NOT EXISTS(SELECT 1 FROM reservations WHERE host=:host)
 AND NOT EXISTS(SELECT 1 FROM inventory WHERE host=:host)
 AND EXISTS(SELECT 1 FROM audit WHERE kind='guarded_inventory_host_empty' AND request_key=:host
   AND sequence > (SELECT COALESCE(max(sequence),0) FROM audit WHERE kind IN ('reconciliation_started','host_detected')
       AND (kind='reconciliation_started' OR request_key=:host))
   AND sequence < (SELECT COALESCE(max(sequence),0) FROM audit WHERE kind='reconciliation_completed'))`,
		sql.Named("host", host)).Scan(&allowed)
	return allowed, err
}

func minInventoryOccurrence(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func completeGuardedDirGeneration(g GuardedDirInventoryGeneration) bool {
	if g.Instances == nil || g.Operations == nil || len(g.Instances) > 1 || len(g.Operations) > guardedInventoryLimit {
		return false
	}
	if g.State != "allocated" {
		return (g.State == "retired" || g.State == "withdrawn") && len(g.Instances) == 0 && len(g.Operations) == 0
	}
	seen := map[string]bool{}
	for _, op := range g.Operations {
		if !routeUUID(op.ID) || seen[op.ID] || op.Instances == nil || len(op.Instances) > 1 ||
			(op.Status != 200 && op.Status != 400 && op.Status != 401) {
			return false
		}
		seen[op.ID] = true
		for _, name := range op.Instances {
			if !bindingName(name) || len(g.Instances) == 1 && name != g.Instances[0].Name {
				return false
			}
		}
	}
	return len(g.Instances) == 0 || bindingName(g.Instances[0].Name) && routeUUID(g.Instances[0].ResourceID)
}

func guardedInventoryCatalog(tx *sql.Tx) (bool, error) {
	var installed bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='guarded_dir_charges')").Scan(&installed)
	return installed, err
}

// The canonical guarded charge already accounts for the exact original. Do
// not import it into generic inventory, which represents independent physical
// charges and is never cleared by the guarded retirement proof.
func verifyGuardedDirGeneration(tx *sql.Tx, a nativeidentity.DirAllocation, g GuardedDirInventoryGeneration) error {
	var referencesGuest bool
	for _, op := range g.Operations {
		referencesGuest = referencesGuest || len(op.Instances) != 0
	}
	installed, err := guardedInventoryCatalog(tx)
	if err != nil {
		return err
	}
	if installed {
		var key, stored, raw string
		var deleted, released bool
		err = tx.QueryRow(`SELECT c.request_key,c.allocation_sha,c.payload,
 EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='delete'),
 EXISTS(SELECT 1 FROM releases l WHERE l.request_key=c.request_key)
 FROM guarded_dir_charges c WHERE c.allocation_id=?`, a.ID).Scan(&key, &stored, &raw, &deleted, &released)
		if err == nil {
			var original nativeidentity.DirAllocation
			if stored != a.Digest() || json.Unmarshal([]byte(raw), &original) != nil || original != a ||
				g.State == "retired" && (!deleted || !released) || g.State == "allocated" && released || len(g.Instances) > 0 && (deleted || released) {
				return ErrReconciliation
			}
			if g.State == "withdrawn" {
				var started nativeidentity.DirIncarnation
				var retained DirDeleteRecord
				if !deleted || readDirEvent(tx, key, "started", &started) != nil || !started.Valid() || started.PreStart.Allocation != a ||
					readDirEvent(tx, key, "delete", &retained) != nil || !nonZeroDigest(retained.ProcessRecord) ||
					started.Digest() != g.OriginalSHA256 || retained.Claim != g.DeleteClaim || retained.Operation != g.DeleteID {
					return ErrReconciliation
				}
				return nil
			}
			if len(g.Instances) == 0 && !referencesGuest {
				return nil
			}
			var pre nativeidentity.DirPreStart
			if readDirEvent(tx, key, "pre_start", &pre) != nil || !pre.Valid() || pre.Allocation != a {
				return ErrReconciliation
			}
			for _, op := range g.Operations {
				if len(op.Instances) != 0 && op.Instances[0] != pre.NativeName {
					return ErrReconciliation
				}
			}
			if len(g.Instances) == 0 {
				return nil
			}
			i := g.Instances[0]
			if pre.NativeName != i.Name || pre.ResourceID != i.ResourceID {
				return ErrReconciliation
			}
			plan, err := executionPlanRecord(tx, key)
			if err != nil || plan.Request.Host != a.Host || plan.Request.Pool != a.GARMPoolID || plan.Execution.Name != i.Name {
				return ErrReconciliation
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	// Birth may create the isolated pool after the lane reservation and
	// before attach/promotion. A guest or a guest operation in that gap holds.
	exists, err := dirLaneTableExists(tx)
	if err != nil || !exists || g.State != "allocated" || len(g.Instances) != 0 || referencesGuest {
		return ErrReconciliation
	}
	var state string
	err = tx.QueryRow(`SELECT state FROM guarded_dir_lane_reservations
 WHERE request_key=? AND controller=? AND host=? AND pool=? AND group_id=?`,
		a.RequestKey, a.Controller, a.Host, a.GARMPoolID, a.GroupID).Scan(&state)
	if err != nil {
		return ErrReconciliation
	}
	if state == "reserved" {
		return nil
	}
	// Grant issuance atomically consumes the lane before stock CREATE
	// establishes a guarded charge. Only the exact unused linked grant can
	// explain this empty, still allocated capsule. Inventory cannot renew it.
	if !installed || state != "consumed" {
		return ErrReconciliation
	}
	var linked bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM guarded_dir_grant_links l
 JOIN broker_grants g USING(grant_id) WHERE l.request_key=? AND l.allocation_sha=?
 AND g.state='unused')`, a.RequestKey, a.Digest()).Scan(&linked)
	if err != nil || !linked {
		return ErrReconciliation
	}
	return nil
}

// Before grant issuance an attached generation has a lane reservation but
// no guarded charge yet. A host reporting empty (or another generation under
// the same request key) must not re-enable that lane. A reservation that has
// not reached attachment can still precede the first physical observation.
func verifyAttachedDirInventory(tx *sql.Tx, controller string, scopes map[string]guardedInventoryScope, generated map[string]bool) error {
	installed, err := dirGenerationSchema(tx, false)
	if err != nil || !installed {
		return err
	}
	lanes, err := readLanePlanningWork(tx)
	if err != nil {
		return err
	}
	for _, lane := range lanes {
		scope, ok := scopes[lane.Pool]
		if !ok || scope.Host != lane.Host {
			return ErrReconciliation
		}
		route, _, err := latestDirGeneration(tx, nativeidentity.DirAllocation{Controller: controller, RepositoryID: scope.RepositoryID, GroupID: scope.GroupID, GARMPoolID: lane.Pool, Host: lane.Host})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if route.Allocation.RequestKey == lane.requestKey && !generated[route.Allocation.Digest()] {
			return ErrReconciliation
		}
	}
	return nil
}

func verifyObservedGuardedDirCharges(tx *sql.Tx, generated map[string]bool) error {
	installed, err := guardedInventoryCatalog(tx)
	if err != nil || !installed {
		return err
	}
	rows, err := tx.Query(`SELECT c.allocation_sha FROM guarded_dir_charges c
 WHERE NOT EXISTS(SELECT 1 FROM releases l WHERE l.request_key=c.request_key)
 UNION ALL SELECT l.allocation_sha FROM guarded_dir_grant_links l
 JOIN broker_grants g USING(grant_id) WHERE g.state='unused' LIMIT ?`, guardedInventoryLimit+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var key string
		if rows.Scan(&key) != nil || !generated[key] || count == guardedInventoryLimit {
			return ErrReconciliation
		}
		count++
	}
	return rows.Err()
}

func verifyGuardedDirStockRows(tx *sql.Tx, act Tier1ActivationRecord, scopes map[string]guardedInventoryScope, rows []GuardedDirInventoryStock, source string) error {
	seenNames, seenRows, seenHandles := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, row := range rows {
		scope, ok := scopes[row.Pool]
		if !ok || scope.Authority.ProviderName != row.Provider || !bindingName(row.Name) || !routeUUID(row.RowID) ||
			seenNames[row.Name] || seenRows[row.RowID] {
			return ErrReconciliation
		}
		seenNames[row.Name], seenRows[row.RowID] = true, true
		if row.Handle == "" && row.PendingWithoutProvider {
			continue
		}
		if row.Handle == "" || seenHandles[row.Handle] {
			return ErrReconciliation
		}
		seenHandles[row.Handle] = true
		var key string
		if tx.QueryRow("SELECT request_key FROM guarded_dir_provider_handles WHERE handle=?", row.Handle).Scan(&key) != nil {
			return ErrReconciliation
		}
		original, err := readDirProviderOriginal(tx, act, scope.Authority, key, true)
		if err != nil || original.Handle != row.Handle || original.Original.PreStart.NativeName != row.Name {
			return ErrReconciliation
		}
		stock, err := readDirStockOrigin(tx, key, original.Original.PreStart.Allocation)
		if err != nil || stock.StockInstance != row.RowID || stock.StockSource != source ||
			row.AgentID != stock.Runner.RunnerID && !(original.Release != nil && row.AgentID == 0) {
			return ErrReconciliation
		}
	}
	return nil
}
