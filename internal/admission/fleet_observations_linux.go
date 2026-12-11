package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
)

const FleetObservationRetention = 7 * 24 * time.Hour

const sqliteFleetObservations = `CREATE TABLE fleet_observations (
 host TEXT NOT NULL,
 minute INTEGER NOT NULL,
 observed_ms INTEGER NOT NULL,
 payload BLOB NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 PRIMARY KEY(host,minute)
) STRICT`

const sqliteFleetTimeIndex = `CREATE INDEX fleet_observations_time ON fleet_observations(observed_ms)`

// FleetObservation keeps independently collected OS measurements and the
// controller's own recorded runner states distinct. Absent signals have no
// measurement for this observation. Ledger summaries do not establish live jobs.
type FleetObservation struct {
	ObservedAt        time.Time                `json:"sampled_at"`
	OS                *hostinventory.OSMetrics `json:"os,omitempty"`
	OSBindingSequence int64                    `json:"os_binding_sequence,omitempty"`
	RunnerStates      *HostRunnerStates        `json:"runner_states,omitempty"`
	RunnerObservedAt  *time.Time               `json:"runner_observed_at,omitempty"`
}

func (p FleetObservation) valid() bool {
	if p.ObservedAt.IsZero() || p.ObservedAt.UnixMilli() <= 0 || p.OS == nil && p.RunnerStates == nil {
		return false
	}
	if p.OS != nil {
		at := time.UnixMilli(p.OS.ObservedUnixMillis)
		if p.OSBindingSequence <= 0 || !p.OS.Valid() || at.Before(p.ObservedAt.Add(-time.Minute)) || at.After(p.ObservedAt.Add(2*time.Second)) {
			return false
		}
	} else if p.OSBindingSequence != 0 {
		return false
	}
	if r := p.RunnerStates; r != nil {
		if p.RunnerObservedAt == nil || p.RunnerObservedAt.IsZero() || p.RunnerObservedAt.After(p.ObservedAt) || p.RunnerObservedAt.Before(p.ObservedAt.Add(-time.Minute)) {
			return false
		}
		for _, count := range []int64{r.Active, r.Idle, r.Provisioning, r.Retiring, r.Held, r.Reserved, r.Other} {
			if count < 0 || count >= 1<<53 {
				return false
			}
		}
	}
	if p.RunnerStates == nil && p.RunnerObservedAt != nil {
		return false
	}
	return true
}

func (s *SQLiteStore) verifyFleetObserverTx(tx *sql.Tx, generation uint64) error {
	if s.ActiveTier1WriterBound() {
		_, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if err != nil || auth.Status != "active" || auth.Generation != generation || auth.AuthorityID != s.WriterAuthorityID() {
			return ErrTier1WriterAuthority
		}
	} else if generation != 0 {
		return ErrDenied
	}
	return nil
}

// InitFleetObservations installs an optional history catalog independently of
// schema generations used to fence admission and writer authority.
func (s *SQLiteStore) InitFleetObservations(ctx context.Context, generation uint64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if err := s.verifyFleetObserverTx(tx, generation); err != nil {
			return err
		}
		for _, object := range []struct{ name, ddl string }{
			{"fleet_observations", sqliteFleetObservations}, {"fleet_observations_time", sqliteFleetTimeIndex},
		} {
			var ddl string
			err := tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=?", object.name).Scan(&ddl)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				if _, err := tx.Exec(object.ddl); err != nil {
					return err
				}
			case err != nil || ddl != object.ddl:
				return ErrDenied
			}
		}
		return nil
	})
}

// RecordFleetObservations adds one observation per host and UTC minute. A
// detached alias cannot receive new samples, and a fenced writer cannot write
// history. This transaction performs neither remote I/O nor capacity mutations.
func (s *SQLiteStore) RecordFleetObservations(ctx context.Context, generation uint64, at time.Time, batch map[string]FleetObservation) error {
	if at.IsZero() || at.UnixMilli() <= 0 {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if err := s.verifyFleetObserverTx(tx, generation); err != nil {
			return err
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		for host, point := range batch {
			if _, enrolled := config.Hosts[host]; !enrolled {
				continue
			}
			if !point.ObservedAt.Equal(at) || !point.valid() {
				return ErrDenied
			}
			if point.OS != nil && point.OSBindingSequence != bindings[host].Sequence {
				point.OS, point.OSBindingSequence = nil, 0
				if point.RunnerStates == nil {
					continue
				}
			}
			raw, err := json.Marshal(point)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO fleet_observations(host,minute,observed_ms,payload) VALUES(?,?,?,?)
 ON CONFLICT(host,minute) DO NOTHING`, host, at.Unix()/60, at.UnixMilli(), raw); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`DELETE FROM fleet_observations WHERE rowid IN (
 SELECT rowid FROM fleet_observations WHERE observed_ms < ? ORDER BY observed_ms LIMIT 5000
)`, at.Add(-FleetObservationRetention).UnixMilli())
		return err
	})
}

func (s *SQLiteStore) FleetHistory(ctx context.Context, host string, since, until time.Time, limit int) ([]FleetObservation, error) {
	if !validHostID(host) || limit < 1 || limit > 1000 || since.After(until) {
		return nil, ErrDenied
	}
	points := []FleetObservation{}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var installed bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='fleet_observations' AND type='table')").Scan(&installed); err != nil || !installed {
			return err
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if _, enrolled := config.Hosts[host]; !enrolled {
			return nil
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT payload FROM fleet_observations WHERE host=? AND minute BETWEEN ? AND ?
 AND observed_ms BETWEEN ? AND ? ORDER BY minute DESC LIMIT ?`, host, since.Unix()/60, until.Unix()/60, since.UnixMilli(), until.UnixMilli(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			var point FleetObservation
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			if json.Unmarshal(raw, &point) != nil || !point.valid() {
				return ErrDenied
			}
			if point.OS != nil && point.OSBindingSequence != bindings[host].Sequence {
				point.OS, point.OSBindingSequence = nil, 0
				if point.RunnerStates == nil {
					continue
				}
			}
			points = append(points, point)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	slices.Reverse(points)
	return points, nil
}
