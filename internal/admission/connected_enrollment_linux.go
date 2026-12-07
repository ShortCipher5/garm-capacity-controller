package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

//go:embed migration-proposals/onboarding-review-connection-identity.sql
var connectedReviewOriginSQL string

//go:embed migration-proposals/onboarding-connected-enrollment.sql
var connectedEnrollmentSQL string

// ConnectedEnrollmentMigrationSQL is applied by the common schema migrator
// inside its own versioned transaction. It never infers facts for old rows.
func ConnectedEnrollmentMigrationSQL() string {
	return connectedReviewOriginSQL + "\n" + connectedEnrollmentSQL
}

// ConnectedHostEnrollment binds the exact reviewed route to a paused stock
// host enrollment. Nothing here grants placement, guarded ZFS, server-side
// RBAC qualification, or custody of host credentials.
type ConnectedHostEnrollment struct {
	ID                 string    `json:"id"`
	HostID             string    `json:"host_id"`
	ReviewID           string    `json:"review_id"`
	ReviewRevision     string    `json:"review_revision"`
	ConnectionID       string    `json:"connection_id"`
	ConnectionRevision int64     `json:"connection_revision"`
	OriginSHA256       string    `json:"origin_sha256"`
	ScopeSHA256        string    `json:"scope_sha256"`
	DaemonSPKISHA256   string    `json:"daemon_spki_sha256"`
	ConnectorRole      string    `json:"connector_role"`
	StoragePool        string    `json:"storage_pool"`
	StorageDriver      string    `json:"storage_driver"`
	Detected           Resources `json:"detected"`
	Headroom           Resources `json:"headroom"`
	Budget             Resources `json:"budget"`
	ObservedAt         time.Time `json:"observed_at"`
	EnrolledAt         time.Time `json:"enrolled_at"`
}

func (e ConnectedHostEnrollment) withID() ConnectedHostEnrollment {
	e.ID = ""
	raw, _ := json.Marshal(e)
	stamp := sha256.Sum256(append([]byte("tier2-connected-host-enrollment/v1\x00"), raw...))
	e.ID = hex.EncodeToString(stamp[:])
	return e
}

var ErrConnectedEnrollmentUnavailable = errors.New("guided connected enrollment migration is not installed")

func connectedEnrollmentSchema(tx *sql.Tx) (bool, error) {
	var enrollmentCount, originCount int
	err := tx.QueryRow(`SELECT
 (SELECT count(*) FROM sqlite_master WHERE
 (type='table' AND name='onboarding_connection_enrollments') OR
 (type='index' AND name IN ('onboarding_enrollment_active_host','onboarding_enrollment_active_connection','onboarding_enrollment_origin_lineage','onboarding_enrollment_daemon_lineage')) OR
 (type='trigger' AND name IN ('onboarding_enrollment_exact_review','onboarding_enrollment_revocation_only','onboarding_enrollment_no_delete'))),
 (SELECT count(*) FROM sqlite_master WHERE
 (type='table' AND name='onboarding_review_connection_identity') OR
 (type='trigger' AND name IN ('onboarding_review_connection_identity_insert_scope','onboarding_review_connection_identity_immutable_update','onboarding_review_connection_identity_immutable_delete')))`).Scan(&enrollmentCount, &originCount)
	if err != nil {
		return false, err
	}
	if enrollmentCount == 0 {
		return false, nil
	}
	if enrollmentCount != 8 || originCount != 4 {
		return false, ErrConflict
	}
	return true, nil
}

type connectedReviewOrigin struct {
	connection          Connection
	origin, scope, spki string
	observed            time.Time
	capability          incusapi.ConnectedEnrollmentCapability
}

func currentConnectedReviewOrigin(ctx context.Context, tx *sql.Tx, review DiscoveryReview, now time.Time) (connectedReviewOrigin, error) {
	var o connectedReviewOrigin
	var originAt, reviewAt string
	var revision int64
	var snapshot []byte
	err := tx.QueryRowContext(ctx, `SELECT i.origin_sha256,i.scope_sha256,i.daemon_spki_sha256,i.identity_observed_at,i.connection_revision,r.observed_at,r.snapshot
FROM onboarding_review_connection_identity i JOIN onboarding_reviews r ON r.id=i.review_id
WHERE i.review_id=? AND i.review_revision=? AND i.connection_id=? AND r.profile=i.connection_id
AND r.revision=i.review_revision AND r.current=1 AND r.consumed_by=''`, review.ID, review.Revision, review.Profile).Scan(&o.origin, &o.scope, &o.spki, &originAt, &revision, &reviewAt, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrConflict
	}
	if err != nil {
		return o, err
	}
	if err = readConnection(tx, review.Profile, &o.connection); err != nil || o.connection.Revision != revision ||
		!discoveryOriginMatches(o.connection, o.origin, o.scope, o.spki) {
		return o, ErrConflict
	}
	started, e1 := time.Parse(time.RFC3339Nano, reviewAt)
	observed, e2 := time.Parse(time.RFC3339Nano, originAt)
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return o, err
	}
	if e1 != nil || e2 != nil || started.UTC().Format(time.RFC3339Nano) != reviewAt || observed.UTC().Format(time.RFC3339Nano) != originAt ||
		observed.Before(started) || observed.After(now) || now.Sub(started) > config.MaxObservationAge {
		return o, ErrConflict
	}
	digest := sha256.Sum256(snapshot)
	var viewed struct {
		Capability *incusapi.ConnectedEnrollmentCapability `json:"connected_enrollment_capability"`
	}
	if len(snapshot) > 2<<20 || hex.EncodeToString(digest[:]) != review.Revision || json.Unmarshal(snapshot, &viewed) != nil ||
		viewed.Capability == nil || !validReviewedCapability(*viewed.Capability) {
		return o, ErrConflict
	}
	o.observed = observed
	o.capability = *viewed.Capability
	return o, nil
}

func lookupEnrollmentTx(ctx context.Context, tx *sql.Tx, where, host string) (ConnectedHostEnrollment, error) {
	var e ConnectedHostEnrollment
	var id, wHost, review, connection, origin, scope, spki string
	var revision int64
	var document []byte
	// The only suffixes are fixed by these two caller paths.
	err := tx.QueryRowContext(ctx, `SELECT id,host_id,review_id,connection_id,connection_revision,
origin_sha256,scope_sha256,daemon_spki_sha256,document FROM onboarding_connection_enrollments WHERE host_id=?`+where, host).Scan(
		&id, &wHost, &review, &connection, &revision, &origin, &scope, &spki, &document)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrDenied
	}
	if err != nil {
		return e, err
	}
	if json.Unmarshal(document, &e) != nil || e.ID != id || e.withID().ID != id || e.HostID != wHost || e.ReviewID != review ||
		e.ConnectionID != connection || e.ConnectionRevision != revision || e.OriginSHA256 != origin || e.ScopeSHA256 != scope ||
		e.DaemonSPKISHA256 != spki || e.ConnectorRole != "stock-observer" {
		return ConnectedHostEnrollment{}, ErrConflict
	}
	return e, nil
}

func readActiveConnectedHostEnrollmentTx(ctx context.Context, tx *sql.Tx, hostID string) (ConnectedHostEnrollment, error) {
	installed, err := connectedEnrollmentSchema(tx)
	if err != nil {
		return ConnectedHostEnrollment{}, err
	}
	if !installed {
		return ConnectedHostEnrollment{}, ErrConnectedEnrollmentUnavailable
	}
	e, err := lookupEnrollmentTx(ctx, tx, " AND revoked_at IS NULL", hostID)
	if err != nil {
		return ConnectedHostEnrollment{}, err
	}
	var connection Connection
	if err := readConnection(tx, e.ConnectionID, &connection); err != nil || connection.Revision != e.ConnectionRevision ||
		!discoveryOriginMatches(connection, e.OriginSHA256, e.ScopeSHA256, e.DaemonSPKISHA256) {
		return ConnectedHostEnrollment{}, ErrConflict
	}
	var reviewBound bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM onboarding_reviews r
JOIN onboarding_review_connection_identity i ON i.review_id=r.id
WHERE r.id=? AND r.revision=? AND r.profile=? AND r.consumed_by=? AND i.review_revision=r.revision
AND i.connection_id=r.profile AND i.connection_revision=? AND i.origin_sha256=? AND i.scope_sha256=? AND i.daemon_spki_sha256=?)`,
		e.ReviewID, e.ReviewRevision, e.ConnectionID, e.HostID, e.ConnectionRevision, e.OriginSHA256, e.ScopeSHA256, e.DaemonSPKISHA256).Scan(&reviewBound); err != nil || !reviewBound {
		return ConnectedHostEnrollment{}, ErrConflict
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return ConnectedHostEnrollment{}, err
	}
	if _, found := config.Hosts[hostID]; !found {
		return ConnectedHostEnrollment{}, ErrDenied
	}
	return e, nil
}

func (s *SQLiteStore) ActiveConnectedHostEnrollment(ctx context.Context, hostID string) (ConnectedHostEnrollment, error) {
	if !validHostID(hostID) {
		return ConnectedHostEnrollment{}, ErrDenied
	}
	var e ConnectedHostEnrollment
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		e, err = readActiveConnectedHostEnrollmentTx(ctx, tx, hostID)
		return err
	})
	return e, err
}

func validReviewedCapability(c incusapi.ConnectedEnrollmentCapability) bool {
	return c.ConnectorRole == "stock-observer" && c.StoragePool != "" && (c.StorageDriver == "dir" || c.StorageDriver == "zfs") &&
		c.CPUMillisTotal > 0 && c.RAMMiBTotal > 0 && c.PoolMiBTotal > 0 && c.PoolMiBUsed >= 0 && c.PoolMiBUsed <= c.PoolMiBTotal
}

func sameReviewedCapability(a, b incusapi.ConnectedEnrollmentCapability) bool {
	// Use can change while an operator reads the review. Both snapshots
	// constrain the budget, but total capacity and actual route cannot change.
	a.PoolMiBUsed = 0
	b.PoolMiBUsed = 0
	return a == b
}

func enrollmentCapacity(f incusapi.ConnectedEnrollmentCapability) (detected, headroom Resources) {
	detected = Resources{CPU: f.CPUMillisTotal, RAM: f.RAMMiBTotal, Disk: f.PoolMiBTotal}
	// Same CPU/RAM reserve as discovery; storage must also cover the already
	// used bytes plus a 10% reserve. Round reserve upwards conservatively.
	reserve := f.PoolMiBTotal / 10
	if f.PoolMiBTotal%10 != 0 {
		reserve++
	}
	headroom = Resources{CPU: max(0, detected.CPU-2000), RAM: max(0, detected.RAM-2048), Disk: max(0, detected.Disk-f.PoolMiBUsed-reserve)}
	return
}

// EnrollConnectedHostFromReview atomically consumes the operator's exact
// current review and stores the fresh opaque connector facts; replay/aliases
// cannot create another capacity budget. The only authorized mode is disabled.
func (s *SQLiteStore) EnrollConnectedHostFromReview(ctx context.Context, hostID string, budget Resources, mode string, review DiscoveryReview, proof incusapi.ConnectedEnrollmentProof) (ConnectedHostEnrollment, error) {
	var saved ConnectedHostEnrollment
	if !validHostID(hostID) || !ValidOnboardingRequestID(review.ID) || !ValidOnboardingProfileID(review.Profile) || !bindingFingerprint(review.Revision) ||
		mode != "disabled" || budget.CPU <= 0 || budget.RAM <= 0 || budget.Disk <= 0 || budget.Runners <= 0 || !validStoredMagnitude(budget) {
		return saved, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		installed, err := connectedEnrollmentSchema(tx)
		if err != nil {
			return err
		}
		if !installed {
			return ErrConnectedEnrollmentUnavailable
		}
		now := s.now().UTC()
		o, err := currentConnectedReviewOrigin(ctx, tx, review, now)
		if err != nil {
			return err
		}
		f, ok := proof.Facts(review.ID, review.Revision, review.Profile, o.connection.Revision)
		if !ok || !f.ObservedAt.After(o.observed) || f.ObservedAt.After(now) || f.Identity.OriginFingerprint() != o.origin ||
			f.Identity.ScopeFingerprint() != o.scope || f.Identity.ServerKeyFingerprint() != o.spki {
			return ErrConflict
		}
		if !validReviewedCapability(f.ConnectedEnrollmentCapability) || !sameReviewedCapability(o.capability, f.ConnectedEnrollmentCapability) {
			return ErrConflict
		}
		detected, headroom := enrollmentCapacity(f.ConnectedEnrollmentCapability)
		_, reviewedHeadroom := enrollmentCapacity(o.capability)
		headroom.CPU = min(headroom.CPU, reviewedHeadroom.CPU)
		headroom.RAM = min(headroom.RAM, reviewedHeadroom.RAM)
		headroom.Disk = min(headroom.Disk, reviewedHeadroom.Disk)
		if !validStoredMagnitude(detected) || budget.CPU > headroom.CPU || budget.RAM > headroom.RAM || budget.Disk > headroom.Disk {
			return ErrDenied
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		for id, b := range bindings {
			if id == hostID {
				if b.ServerKeyFingerprint != o.spki || b.OriginFingerprint != o.origin || b.ScopeFingerprint != o.scope {
					return ErrConflict
				}
			} else if b.ServerKeyFingerprint == o.spki || b.OriginFingerprint == o.origin || b.ScopeFingerprint == o.scope {
				return ErrConflict
			}
		}
		var duplicate bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM onboarding_connection_enrollments
   WHERE (host_id=? OR connection_id=? OR origin_sha256=? OR daemon_spki_sha256=?)
   AND (revoked_at IS NULL OR host_id<>? OR connection_id<>? OR origin_sha256<>? OR scope_sha256<>? OR daemon_spki_sha256<>?))`,
			hostID, review.Profile, o.origin, o.spki, hostID, review.Profile, o.origin, o.scope, o.spki).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate {
			return ErrConflict
		}
		if existing, found := config.Hosts[hostID]; found {
			previous, err := lookupEnrollmentTx(ctx, tx, " AND revoked_at IS NOT NULL ORDER BY connection_revision DESC LIMIT 1", hostID)
			if err != nil || previous.StoragePool != f.StoragePool || previous.StorageDriver != f.StorageDriver ||
				previous.ConnectionRevision >= o.connection.Revision || existing.Mode != "disabled" || existing.Budget != budget {
				return ErrConflict
			}
			existing.Healthy = false
			existing.Detected = &detected
			existing.ObservedAt = f.ObservedAt
			config.Hosts[hostID] = existing
			if err := storeConnectedHostConfig(tx, config); err != nil {
				return err
			}
		} else if err := s.enrollHostTx(tx, hostID, budget, mode, &detected, f.ObservedAt); err != nil {
			return err
		}
		e := ConnectedHostEnrollment{HostID: hostID, ReviewID: review.ID, ReviewRevision: review.Revision, ConnectionID: review.Profile, ConnectionRevision: o.connection.Revision,
			OriginSHA256: o.origin, ScopeSHA256: o.scope, DaemonSPKISHA256: o.spki, ConnectorRole: "stock-observer", StoragePool: f.StoragePool, StorageDriver: f.StorageDriver,
			Budget: budget, Detected: detected, Headroom: headroom, ObservedAt: f.ObservedAt, EnrolledAt: now}.withID()
		document, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onboarding_connection_enrollments(id,host_id,review_id,connection_id,connection_revision,origin_sha256,scope_sha256,daemon_spki_sha256,document) VALUES(?,?,?,?,?,?,?,?,?)`, e.ID, e.HostID, e.ReviewID, e.ConnectionID, e.ConnectionRevision, e.OriginSHA256, e.ScopeSHA256, e.DaemonSPKISHA256, document); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE onboarding_reviews SET consumed_by=? WHERE id=?", hostID, review.ID); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "onboarding_connected_host_enrolled", e.ID, now); err != nil {
			return err
		}
		saved = e
		return nil
	})
	if err != nil {
		return ConnectedHostEnrollment{}, err
	}
	return saved, nil
}

func storeConnectedHostConfig(tx *sql.Tx, config Config) error {
	if err := validateConfig(config); err != nil {
		return err
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE metadata SET config=?,ready=0,nonce='',began_at='' WHERE id=1", encoded)
	return err
}

func (s *SQLiteStore) revokeConnectedHostTx(tx *sql.Tx, connectionID string) error {
	installed, err := connectedEnrollmentSchema(tx)
	if err != nil || !installed {
		return err
	}
	var id, hostID string
	err = tx.QueryRow("SELECT id,host_id FROM onboarding_connection_enrollments WHERE connection_id=? AND revoked_at IS NULL", connectionID).Scan(&id, &hostID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return err
	}
	if h, exists := config.Hosts[hostID]; exists {
		h.Mode = "disabled"
		h.Healthy = false
		config.Hosts[hostID] = h
		if err := storeConnectedHostConfig(tx, config); err != nil {
			return err
		}
	}
	now := s.now().UTC()
	if _, err := tx.Exec("UPDATE onboarding_connection_enrollments SET revoked_at=? WHERE id=?", now.Format(time.RFC3339Nano), id); err != nil {
		return err
	}
	if err := revokeMonitorAdoptionTx(tx, hostID, id, now); err != nil {
		return err
	}
	return sqliteAudit(tx, "onboarding_connected_host_revoked", id, now)
}

// RevalidateConnectedEnrollmentTargets is a startup-only check against frozen
// deployment policy. The predicate must be local/pure: it runs with the
// admission database write lock. Removed aliases/pools revoke only guided
// enrollments, leaving ordinary unbound legacy connection intents untouched.
func (s *SQLiteStore) RevalidateConnectedEnrollmentTargets(ctx context.Context, allowed func(Connection, string) bool) error {
	if s == nil || ctx == nil || allowed == nil {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		installed, err := connectedEnrollmentSchema(tx)
		if err != nil {
			return err
		}
		if !installed {
			return ErrConnectedEnrollmentUnavailable
		}
		rows, err := tx.QueryContext(ctx, "SELECT host_id FROM onboarding_connection_enrollments WHERE revoked_at IS NULL ORDER BY host_id")
		if err != nil {
			return err
		}
		var hosts []string
		for rows.Next() {
			var host string
			if err := rows.Scan(&host); err != nil {
				rows.Close()
				return err
			}
			hosts = append(hosts, host)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, host := range hosts {
			e, err := readActiveConnectedHostEnrollmentTx(ctx, tx, host)
			if err != nil {
				return err
			}
			var connection Connection
			if err := readConnection(tx, e.ConnectionID, &connection); err != nil {
				return err
			}
			if allowed(connection, e.StoragePool) {
				continue
			}
			if connection.Revision >= 9007199254740991 {
				return ErrConflict
			}
			connection.Revision++
			connection.State = "revoked"
			if err := s.writeConnection(tx, connection); err != nil {
				return err
			}
		}
		return nil
	})
}
