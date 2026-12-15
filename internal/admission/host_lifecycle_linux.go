//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const hostDecommissionSchemaSQL = `
CREATE TABLE IF NOT EXISTS host_decommissions (
	host_id TEXT PRIMARY KEY NOT NULL,
	decommissioned_at TEXT NOT NULL,
	reason TEXT NOT NULL,
	revoked_enrollment_id TEXT NOT NULL DEFAULT '',
	revoked_monitor INTEGER NOT NULL DEFAULT 0
) STRICT;
`

var hostGroupEligibilityRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func validOptionalAdminText(value string, max int) bool {
	if len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func normalizeHostMetadata(m *HostMetadata) (*HostMetadata, bool) {
	if m == nil {
		return nil, false
	}
	label := strings.TrimSpace(m.Label)
	notes := strings.TrimSpace(m.Notes)
	if !validOptionalAdminText(label, 80) || !validOptionalAdminText(notes, 256) || len(m.EligibleGroups) > 16 {
		return nil, false
	}
	seen := make(map[string]bool, len(m.EligibleGroups))
	groups := make([]string, 0, len(m.EligibleGroups))
	for _, raw := range m.EligibleGroups {
		g := strings.TrimSpace(raw)
		if !hostGroupEligibilityRe.MatchString(g) {
			return nil, false
		}
		if !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	if label == "" && notes == "" && len(groups) == 0 {
		return nil, true
	}
	return &HostMetadata{
		Label:          label,
		Notes:          notes,
		EligibleGroups: groups,
	}, true
}

// HostEnrollmentSummary summarizes an active connected enrollment without
// exposing any secret material.
type HostEnrollmentSummary struct {
	ID               string    `json:"id"`
	ConnectionID     string    `json:"connection_id"`
	DaemonSPKISHA256 string    `json:"daemon_spki_sha256"`
	StoragePool      string    `json:"storage_pool"`
	StorageDriver    string    `json:"storage_driver"`
	EnrolledAt       time.Time `json:"enrolled_at"`
}

// HostMonitorSummary summarizes an active compatible monitor adoption bound to
// the server's current enrollment.
type HostMonitorSummary struct {
	Collector       string    `json:"collector"`
	BootID          string    `json:"boot_id"`
	MachineIDSHA256 string    `json:"machine_id_sha256"`
	AdoptedAt       time.Time `json:"adopted_at"`
}

// CommissioningCheck is a read-only projection of the same transaction as
// the enrollment receipts. It never grants authority or releases a charge.
type CommissioningCheck struct {
	Checked   time.Time `json:"checked_at"`
	Stage     string    `json:"stage"`
	Next      string    `json:"next"`
	Blockers  []string  `json:"blockers"`
	Policy    string    `json:"policy_sha256,omitempty"`
	QuotaAt   int64     `json:"quota_at_ms,omitempty"`
	Uncovered []string  `json:"uncovered_dir_pools,omitempty"`
}

// HostLifecycleSummary is a read-only snapshot of a server's controller state,
// active runner/charge state, pool/group links, verified identity summaries,
// activation blockers, and safe controller-decommission blockers.
type HostLifecycleSummary struct {
	Commissioning        CommissioningCheck     `json:"commissioning"`
	CommissionedBudget   *Resources             `json:"commissioned_budget,omitempty"`
	HostID               string                 `json:"host_id"`
	PolicyRevision       string                 `json:"policy_revision"`
	Mode                 string                 `json:"mode"`
	Healthy              bool                   `json:"last_observed_healthy"`
	ObservedAt           time.Time              `json:"observed_at"`
	Budget               Resources              `json:"budget"`
	Allocated            Resources              `json:"allocated"`
	CPUCapMillis         int64                  `json:"cpu_cap_millis,omitempty"`
	Detected             *Resources             `json:"detected,omitempty"`
	Metadata             *HostMetadata          `json:"metadata,omitempty"`
	ActiveReservations   int                    `json:"active_reservations"`
	UnknownReservations  int                    `json:"unknown_reservations"`
	InventoryCount       int                    `json:"inventory_count"`
	UnusedGrants         int                    `json:"unused_grants"`
	Pools                []string               `json:"pools"`
	Groups               []string               `json:"groups"`
	NativeDomainBindings int                    `json:"native_domain_bindings"`
	EnrollmentReview     *DiscoveryReview       `json:"enrollment_review,omitempty"`
	ConnectedEnrollment  *HostEnrollmentSummary `json:"connected_enrollment,omitempty"`
	MonitorAdoption      *HostMonitorSummary    `json:"monitor_adoption,omitempty"`
	ActivationBlockers   []string               `json:"activation_blockers"`
	DecommissionBlockers []string               `json:"decommission_blockers"`
	DecommissionReady    bool                   `json:"decommission_ready"`
	IdentityNotice       string                 `json:"identity_notice"`
	DecommissionNotice   string                 `json:"decommission_notice"`
}

// ReadHostLifecycle returns an authoritative read-only lifecycle summary for
// one configured host inside a single SQLite read transaction.
func (s *SQLiteStore) ReadHostLifecycle(ctx context.Context, hostID string, provisioning bool) (HostLifecycleSummary, error) {
	var out HostLifecycleSummary
	if !validAdminText(hostID, 256) {
		return out, ErrDenied
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		config, ready, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		host, ok := config.Hosts[hostID]
		if !ok {
			return ErrDenied
		}
		out = HostLifecycleSummary{
			HostID:         hostID,
			PolicyRevision: PolicyRevision(config),
			Mode:           host.Mode,
			Healthy:        host.Healthy,
			ObservedAt:     host.ObservedAt,
			Budget:         host.Budget,
			CPUCapMillis:   host.CPUCapMillis,
			Detected:       host.Detected,
			Metadata:       host.Metadata,
			Pools:          []string{},
			Groups:         []string{},
			IdentityNotice: "Connection, TLS/SSH trust, boot ID, and storage identity are verified during onboarding " +
				"and never edited via operator metadata; changing them requires re-verification or re-enrollment.",
			DecommissionNotice: "Controller decommission removes the server from controller management and revokes its " +
				"controller enrollment and monitor adoption while preserving audit history. It never wipes, powers off, or destroys infrastructure.",
		}
		// Both legacy and connected enrollment consume a single reviewed discovery
		// in the host transaction. Preserve that original identity on readback.
		var review DiscoveryReview
		err = tx.QueryRowContext(ctx, `SELECT id,revision,profile FROM onboarding_reviews
			WHERE consumed_by=? ORDER BY rowid DESC LIMIT 1`, hostID).Scan(&review.ID, &review.Revision, &review.Profile)
		if err == nil {
			out.EnrollmentReview = &review
		} else if err != sql.ErrNoRows {
			return err
		}

		for poolID, pool := range config.Pools {
			if slices.Contains(pool.Hosts, hostID) {
				out.Pools = append(out.Pools, poolID)
			}
		}
		sort.Strings(out.Pools)

		bp, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		for _, g := range bp.Groups {
			if slices.Contains(g.Hosts, hostID) {
				out.Groups = append(out.Groups, g.ID)
			}
		}
		sort.Strings(out.Groups)

		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocation, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		out.Allocated = allocation.Hosts[hostID]
		for key, reservation := range reservations {
			if reservation.Request.Host != hostID || released[key] {
				continue
			}
			if reservation.State == "unknown" || reservation.State == "failed" {
				out.UnknownReservations++
			} else {
				out.ActiveReservations++
			}
		}
		for _, resource := range inventory {
			if resource.Host == hostID {
				out.InventoryCount++
			}
		}
		grants, err := sqliteBrokerGrants(tx)
		if err != nil {
			return err
		}
		for _, grant := range grants {
			if grant.State == "unused" && grant.Spec.Host == hostID {
				out.UnusedGrants++
			}
		}
		var hasNativeDomains int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='native_domain_bindings'").Scan(&hasNativeDomains); err != nil {
			return err
		}
		if hasNativeDomains == 1 {
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM native_domain_bindings WHERE host=?", hostID).Scan(&out.NativeDomainBindings); err != nil {
				return err
			}
		}

		enrolledSchema, err := connectedEnrollmentSchema(tx)
		if err != nil {
			return err
		}
		if enrolledSchema {
			enrolled, err := readActiveConnectedHostEnrollmentTx(ctx, tx, hostID)
			if err == nil {
				out.ConnectedEnrollment = &HostEnrollmentSummary{
					ID:               enrolled.ID,
					ConnectionID:     enrolled.ConnectionID,
					DaemonSPKISHA256: enrolled.DaemonSPKISHA256,
					StoragePool:      enrolled.StoragePool,
					StorageDriver:    enrolled.StorageDriver,
					EnrolledAt:       enrolled.EnrolledAt,
				}
			} else if !errors.Is(err, ErrDenied) {
				return err
			}
		}

		monSchema, err := monitorAdoptionSchemaInstalled(tx)
		if err != nil {
			return err
		}
		if monSchema {
			mon, ok, err := readActiveMonitorAdoptionTx(ctx, tx, hostID)
			if err != nil {
				return err
			}
			if ok {
				out.MonitorAdoption = &HostMonitorSummary{
					Collector:       mon.Collector,
					BootID:          mon.BootID,
					MachineIDSHA256: mon.MachineIDSHA256,
					AdoptedAt:       mon.AdoptedAt,
				}
			}
		}

		out.ActivationBlockers = s.computeHostActivationBlockersTx(tx, config, hostID, ready, provisioning)
		if s.ActiveTier1WriterBound() {
			act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
			if err != nil {
				return err
			}
			commissioned := slices.ContainsFunc(act.Spec.Scopes, func(sc Tier1ScopePin) bool { return sc.Host == hostID && !act.Spec.IsPoolDetached(sc.PoolID) }) ||
				slices.ContainsFunc(act.Spec.BirthScopes, func(b Tier1BirthScope) bool {
					return b.Scope.Host == hostID && !act.Spec.IsPoolDetached(b.Scope.PoolID)
				})
			if commissioned {
				ceiling, err := fleetHostBudget(tx, hostID, host.Budget)
				if err != nil {
					return err
				}
				out.CommissionedBudget = &ceiling
			} else {
				out.ActivationBlockers = append(out.ActivationBlockers, "This server is outside the active writer’s commissioned scope.")
			}
		}
		now := s.now()
		current := out.ActivationBlockers
		if host.Mode == "enabled" {
			current = append(s.currentHostBlockers(tx, config, hostID, ready, provisioning), current...)
		}
		out.Commissioning = commissioningCheck(out, host, now, current, fairStatus(tx, config, hostID, now))
		out.DecommissionBlockers = computeHostDecommissionBlockers(config, hostID, out)
		out.DecommissionReady = len(out.DecommissionBlockers) == 0
		return nil
	})
	return out, err
}

func (s *SQLiteStore) computeHostActivationBlockersTx(tx *sql.Tx, config Config, id string, ready, provisioning bool) []string {
	host := config.Hosts[id]
	if host.Mode == "enabled" {
		return []string{}
	}
	return s.currentHostBlockers(tx, config, id, ready, provisioning)
}

func (s *SQLiteStore) currentHostBlockers(tx *sql.Tx, config Config, id string, ready, provisioning bool) []string {
	host := config.Hosts[id]
	blockers := []string{}
	if !provisioning {
		blockers = append(blockers, "Gateway provisioning is disabled.")
	}
	if !ready {
		blockers = append(blockers, "Authoritative inventory has not completed reconciliation.")
	}
	age := s.now().Sub(host.ObservedAt)
	if !host.Healthy || age < 0 || age > config.MaxObservationAge {
		blockers = append(blockers, "A fresh healthy backend observation is required.")
	}
	if host.Budget.CPU <= 0 || host.Budget.RAM <= 0 || host.Budget.Runners <= 0 {
		blockers = append(blockers, "Positive CPU, memory, and runner budgets are required.")
	}
	if !hostHasPool(config, id) {
		blockers = append(blockers, "No ledger pool includes this server.")
	}
	if err := s.checkHostActivation(tx, config, id, ready && provisioning); err != nil && len(blockers) == 0 {
		blockers = append(blockers, "An authenticated backend binding and post-discovery reconciliation are required.")
	}
	return blockers
}

func computeHostDecommissionBlockers(config Config, hostID string, summary HostLifecycleSummary) []string {
	blockers := []string{}
	if summary.Mode != "disabled" && summary.Mode != "draining" {
		blockers = append(blockers, "Server must be paused (disabled) or draining before controller decommission.")
	}
	if len(config.Hosts) <= 1 {
		blockers = append(blockers, "Cannot decommission the sole remaining configured server in the ledger.")
	}
	if summary.ActiveReservations > 0 {
		blockers = append(blockers, fmt.Sprintf("%d active runner reservation(s) remain charged on this server.", summary.ActiveReservations))
	}
	if summary.UnknownReservations > 0 {
		blockers = append(blockers, fmt.Sprintf("%d unknown/failed reservation(s) remain charged pending authoritative reconciliation.", summary.UnknownReservations))
	}
	if summary.InventoryCount > 0 {
		blockers = append(blockers, fmt.Sprintf("%d live inventory resource(s) are still observed on this server.", summary.InventoryCount))
	}
	if summary.UnusedGrants > 0 {
		blockers = append(blockers, fmt.Sprintf("%d unused broker grant(s) remain charged on this server until durable settlement.", summary.UnusedGrants))
	}
	if len(summary.Pools) > 0 {
		blockers = append(blockers, fmt.Sprintf("Server is still linked to %d ledger pool(s): %s.", len(summary.Pools), strings.Join(summary.Pools, ", ")))
	}
	if len(summary.Groups) > 0 {
		blockers = append(blockers, fmt.Sprintf("Server is still linked to %d server group(s): %s.", len(summary.Groups), strings.Join(summary.Groups, ", ")))
	}
	if summary.NativeDomainBindings > 0 {
		blockers = append(blockers, fmt.Sprintf("%d native domain binding(s) still reference this server.", summary.NativeDomainBindings))
	}
	return blockers
}

// decommissionHostTx safely removes a drained/paused server with zero active
// charges, live inventory, or pool/group links from controller management in
// the caller's BEGIN IMMEDIATE transaction. It atomically revokes any active
// connected enrollment and monitor adoption, records a durable tombstone and
// audit entry, and never touches or destroys physical infrastructure.
func (s *SQLiteStore) decommissionHostTx(ctx context.Context, tx *sql.Tx, config Config, hostID, reason string) error {
	host, ok := config.Hosts[hostID]
	if !ok {
		return ErrDenied
	}
	if (host.Mode != "disabled" && host.Mode != "draining") || len(config.Hosts) <= 1 || hostHasPool(config, hostID) {
		return ErrHostDecommissionBlocked
	}
	bp, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	for _, g := range bp.Groups {
		if slices.Contains(g.Hosts, hostID) {
			return ErrHostDecommissionBlocked
		}
	}
	var activeCount int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM reservations r LEFT JOIN releases x USING(request_key) WHERE r.host=? AND x.request_key IS NULL) +
		(SELECT count(*) FROM inventory WHERE host=?)`, hostID, hostID).Scan(&activeCount); err != nil {
		return err
	}
	if activeCount > 0 {
		return ErrHostDecommissionBlocked
	}
	grants, err := sqliteBrokerGrants(tx)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		if grant.State == "unused" && grant.Spec.Host == hostID {
			return ErrHostDecommissionBlocked
		}
	}
	var hasNativeDomains int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='native_domain_bindings'").Scan(&hasNativeDomains); err != nil {
		return err
	}
	if hasNativeDomains == 1 {
		var domainCount int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM native_domain_bindings WHERE host=?", hostID).Scan(&domainCount); err != nil {
			return err
		}
		if domainCount > 0 {
			return ErrHostDecommissionBlocked
		}
	}

	return s.revokeAndTombstoneHostTx(ctx, tx, hostID, reason, true)
}

// revokeAndTombstoneHostTx revokes live connected enrollment and monitor
// adoption and records a durable host tombstone. Active Tier 1 withdrawals keep
// immutable host/domain binding rows so historical profiles remain verifiable.
func (s *SQLiteStore) revokeAndTombstoneHostTx(ctx context.Context, tx *sql.Tx, hostID, reason string, clearBinding bool) error {
	now := s.now().UTC()
	var revokedEnrollmentID string
	enrolledSchema, err := connectedEnrollmentSchema(tx)
	if err != nil {
		return err
	}
	if enrolledSchema {
		var eid string
		err := tx.QueryRowContext(ctx, "SELECT id FROM onboarding_connection_enrollments WHERE host_id=? AND revoked_at IS NULL", hostID).Scan(&eid)
		if err == nil {
			revokedEnrollmentID = eid
			if _, err := tx.ExecContext(ctx, "UPDATE onboarding_connection_enrollments SET revoked_at=? WHERE id=?", now.Format(time.RFC3339Nano), eid); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "onboarding_connected_host_revoked", eid, now); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	revokedMonitor := 0
	monSchema, err := monitorAdoptionSchemaInstalled(tx)
	if err != nil {
		return err
	}
	if monSchema {
		res, err := tx.ExecContext(ctx, `UPDATE onboarding_monitor_adoptions SET revoked_at=?
WHERE (host_id=? OR (connected_enrollment_id=? AND ?!='' )) AND revoked_at IS NULL`,
			now.Format(time.RFC3339Nano), hostID, revokedEnrollmentID, revokedEnrollmentID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			revokedMonitor = 1
			auditKey := hostID
			if revokedEnrollmentID != "" {
				auditKey = revokedEnrollmentID
			}
			if err := sqliteAudit(tx, "onboarding_monitor_revoked", auditKey, now); err != nil {
				return err
			}
		}
	}

	if clearBinding {
		var hasHostBindings int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='host_bindings'").Scan(&hasHostBindings); err != nil {
			return err
		}
		if hasHostBindings == 1 {
			if _, err := tx.ExecContext(ctx, "DELETE FROM host_bindings WHERE host=?", hostID); err != nil {
				return err
			}
		}
	}

	if _, err := tx.ExecContext(ctx, hostDecommissionSchemaSQL); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO host_decommissions
(host_id, decommissioned_at, reason, revoked_enrollment_id, revoked_monitor)
VALUES(?, ?, ?, ?, ?)`, hostID, now.Format(time.RFC3339Nano), reason, revokedEnrollmentID, revokedMonitor); err != nil {
		return err
	}
	return sqliteAudit(tx, "host_decommissioned", hostID, now)
}

func commissioningCheck(out HostLifecycleSummary, h Host, now time.Time, blocks []string, f FairStatus) CommissioningCheck {
	c := CommissioningCheck{Checked: now, Blockers: slices.Clone(blocks)}
	if p := h.FairUse; p != nil && p.Mode == "enforce" {
		c.Policy = p.Digest()
		r := f.Runtime
		if r != nil && r.Policy == c.Policy {
			c.QuotaAt = r.At
			for _, id := range out.Pools {
				if !r.CoversDIR(id, "") {
					c.Uncovered = append(c.Uncovered, id)
				}
			}
		}
	}
	switch {
	case h.Mode == "draining":
		c.Stage = "Draining"
		c.Next = "Check every pool for idle runners, unused grants and unresolved charges before decommissioning."
	case len(blocks) > 0:
		c.Stage = "Awaiting verification"
		c.Next = blocks[0]
	case c.Policy != "" && c.QuotaAt == 0:
		c.Stage = "Awaiting CPU enrollment"
		c.Next = "Ask the host custodian to check the effective policy digest, current boot, pinned slices and signed inventory."
	case f.Held:
		c.Stage = "Resource hold"
		c.Next = f.Reason
	case len(c.Uncovered) > 0:
		c.Stage = "Check DIR routes"
		c.Next = "Verify the listed pools against the approved capsule slices before relying on guarded DIR capacity."
	case h.Mode != "enabled":
		c.Stage = "Paused"
		c.Next = "Review mode and standing approval before enabling new claims."
	case len(out.Groups) == 0:
		c.Stage = "Review membership"
		c.Next = "Select eligible profiles and add the server and repository pools to a shared scaling group."
	default:
		c.Stage = "Enabled"
		c.Next = "Check the selected pool’s approval and current demand in the placement review."
	}
	return c
}
