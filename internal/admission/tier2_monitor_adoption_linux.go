//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"time"
)

const tier2MonitorAdoptionSchemaSQL = `
CREATE TABLE IF NOT EXISTS onboarding_monitor_adoptions (
	host_id TEXT NOT NULL,
	connected_enrollment_id TEXT NOT NULL,
	machine_id_sha256 TEXT NOT NULL,
	boot_id TEXT NOT NULL,
	collector TEXT NOT NULL,
	artifact_sha256 TEXT NOT NULL,
	observer_server_spki_sha256 TEXT NOT NULL,
	observer_client_spki_sha256 TEXT NOT NULL,
	adopted_at TEXT NOT NULL,
	revoked_at TEXT,
	PRIMARY KEY (host_id, connected_enrollment_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS onboarding_monitor_adoption_active_host
	ON onboarding_monitor_adoptions(host_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS onboarding_monitor_adoption_active_enrollment
	ON onboarding_monitor_adoptions(connected_enrollment_id) WHERE revoked_at IS NULL;
`

var tier2MonitorAdoptionBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Tier2MonitorAdoption binds an adopted/preserved existing compatible monitor
// to one exact active connected enrollment, physical machine, boot, artifact,
// and observer mTLS role. Revoking or re-enrolling the host atomically revokes
// this binding in the same SQLite transaction.
type Tier2MonitorAdoption struct {
	HostID                string    `json:"host_id"`
	ConnectedEnrollmentID string    `json:"connected_enrollment_id"`
	MachineIDSHA256       string    `json:"machine_id_sha256"`
	BootID                string    `json:"boot_id"`
	Collector             string    `json:"collector"`
	ArtifactSHA256        string    `json:"artifact_sha256"`
	ObserverServerSPKISHA string    `json:"observer_server_spki_sha256"`
	ObserverClientSPKISHA string    `json:"observer_client_spki_sha256"`
	AdoptedAt             time.Time `json:"adopted_at"`
}

func (a Tier2MonitorAdoption) validIdentity() bool {
	return validHostID(a.HostID) && bindingFingerprint(a.ConnectedEnrollmentID) &&
		bindingFingerprint(a.MachineIDSHA256) &&
		tier2MonitorAdoptionBootID.MatchString(a.BootID) && a.BootID != "00000000-0000-0000-0000-000000000000" &&
		a.Collector != "" && len(a.Collector) <= 128 &&
		bindingFingerprint(a.ArtifactSHA256) &&
		bindingFingerprint(a.ObserverServerSPKISHA) && bindingFingerprint(a.ObserverClientSPKISHA) &&
		a.ObserverServerSPKISHA != a.ObserverClientSPKISHA
}

func (s *SQLiteStore) InitializeTier2MonitorAdoptions(ctx context.Context) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, tier2MonitorAdoptionSchemaSQL)
		return err
	})
}

func monitorAdoptionSchemaInstalled(tx *sql.Tx) (bool, error) {
	var count int
	err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='onboarding_monitor_adoptions'`).Scan(&count)
	return count == 1, err
}

// RecordTier2MonitorAdoption durably records preservation/adoption of a
// verified compatible monitor inside one BEGIN IMMEDIATE transaction. Calling
// it repeatedly for the exact same active identity is idempotent; attempting
// to adopt a different machine/boot/artifact/observer for an already-adopted
// host without revocation fails with ErrConflict.
func (s *SQLiteStore) RecordTier2MonitorAdoption(ctx context.Context, rec Tier2MonitorAdoption) (Tier2MonitorAdoption, error) {
	var saved Tier2MonitorAdoption
	if !rec.validIdentity() {
		return saved, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, tier2MonitorAdoptionSchemaSQL); err != nil {
			return err
		}
		enrolled, err := readActiveConnectedHostEnrollmentTx(ctx, tx, rec.HostID)
		if err != nil {
			return err
		}
		// The host can leave disabled mode after the gateway's final
		// observation. Check mode under the same lock as the adoption write.
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if enrolled.ID != rec.ConnectedEnrollmentID || config.Hosts[rec.HostID].Mode != "disabled" {
			return ErrConflict
		}
		existing, found, err := readActiveMonitorAdoptionTx(ctx, tx, rec.HostID)
		if err != nil {
			return err
		}
		if found {
			same := existing.ConnectedEnrollmentID == rec.ConnectedEnrollmentID &&
				existing.MachineIDSHA256 == rec.MachineIDSHA256 &&
				existing.BootID == rec.BootID &&
				existing.Collector == rec.Collector &&
				existing.ArtifactSHA256 == rec.ArtifactSHA256 &&
				existing.ObserverServerSPKISHA == rec.ObserverServerSPKISHA &&
				existing.ObserverClientSPKISHA == rec.ObserverClientSPKISHA
			if !same {
				return ErrConflict
			}
			saved = existing
			return nil
		}
		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO onboarding_monitor_adoptions
(host_id,connected_enrollment_id,machine_id_sha256,boot_id,collector,artifact_sha256,observer_server_spki_sha256,observer_client_spki_sha256,adopted_at)
VALUES(?,?,?,?,?,?,?,?,?)`,
			rec.HostID, rec.ConnectedEnrollmentID, rec.MachineIDSHA256, rec.BootID,
			rec.Collector, rec.ArtifactSHA256, rec.ObserverServerSPKISHA, rec.ObserverClientSPKISHA,
			now.Format(time.RFC3339Nano)); err != nil {
			return ErrConflict
		}
		if err := sqliteAudit(tx, "onboarding_monitor_adopted", rec.ConnectedEnrollmentID, now); err != nil {
			return err
		}
		rec.AdoptedAt = now
		saved = rec
		return nil
	})
	if err != nil {
		return Tier2MonitorAdoption{}, err
	}
	return saved, nil
}

// ActiveTier2MonitorAdoption returns the active non-revoked monitor adoption
// bound to the host's current active connected enrollment.
func (s *SQLiteStore) ActiveTier2MonitorAdoption(ctx context.Context, hostID string) (Tier2MonitorAdoption, bool, error) {
	if !validHostID(hostID) {
		return Tier2MonitorAdoption{}, false, ErrDenied
	}
	var out Tier2MonitorAdoption
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		installed, err := monitorAdoptionSchemaInstalled(tx)
		if err != nil || !installed {
			return err
		}
		rec, ok, err := readActiveMonitorAdoptionTx(ctx, tx, hostID)
		if err != nil || !ok {
			return err
		}
		enrolled, err := readActiveConnectedHostEnrollmentTx(ctx, tx, hostID)
		if err != nil {
			if errors.Is(err, ErrDenied) {
				return nil
			}
			return err
		}
		if enrolled.ID != rec.ConnectedEnrollmentID {
			return ErrConflict
		}
		out, found = rec, true
		return nil
	})
	return out, found, err
}

func readActiveMonitorAdoptionTx(ctx context.Context, tx *sql.Tx, hostID string) (Tier2MonitorAdoption, bool, error) {
	var rec Tier2MonitorAdoption
	var adoptedAt string
	err := tx.QueryRowContext(ctx, `SELECT host_id,connected_enrollment_id,machine_id_sha256,boot_id,collector,artifact_sha256,observer_server_spki_sha256,observer_client_spki_sha256,adopted_at
FROM onboarding_monitor_adoptions WHERE host_id=? AND revoked_at IS NULL`, hostID).Scan(
		&rec.HostID, &rec.ConnectedEnrollmentID, &rec.MachineIDSHA256, &rec.BootID,
		&rec.Collector, &rec.ArtifactSHA256, &rec.ObserverServerSPKISHA, &rec.ObserverClientSPKISHA, &adoptedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Tier2MonitorAdoption{}, false, nil
	}
	if err != nil {
		return Tier2MonitorAdoption{}, false, err
	}
	parsed, err := time.Parse(time.RFC3339Nano, adoptedAt)
	if err != nil {
		return Tier2MonitorAdoption{}, false, ErrConflict
	}
	rec.AdoptedAt = parsed
	return rec, true, nil
}

func revokeMonitorAdoptionTx(tx *sql.Tx, hostID, enrollmentID string, now time.Time) error {
	installed, err := monitorAdoptionSchemaInstalled(tx)
	if err != nil || !installed {
		return err
	}
	res, err := tx.Exec(`UPDATE onboarding_monitor_adoptions SET revoked_at=?
WHERE (host_id=? OR connected_enrollment_id=?) AND revoked_at IS NULL`,
		now.Format(time.RFC3339Nano), hostID, enrollmentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return sqliteAudit(tx, "onboarding_monitor_revoked", enrollmentID, now)
	}
	return nil
}
