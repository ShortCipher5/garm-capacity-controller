package pressurehold

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
)

const maxSnapshotHosts = 256

// RosterHost is a caller-verified canonical host and exact binding/enrollment
// digest. The store does not discover or authenticate enrollment. Binding
// changes invalidate the revision but do not clear the same host's hold.
type RosterHost struct {
	Host          string
	BindingDigest string
}

type HostRevision struct {
	RosterHost
	Revision int64
	Held     bool
}

type Snapshot struct {
	Token [32]byte
	Hosts []HostRevision
}

// Snapshot reads the current transition for every host from one SQLite read
// transaction. Unknown hosts and malformed rows refuse the entire result.
func (s *Store) Snapshot(ctx context.Context, roster []RosterHost) (Snapshot, error) {
	if len(roster) == 0 || len(roster) > maxSnapshotHosts {
		return Snapshot{}, ErrInvalid
	}
	exact := append([]RosterHost(nil), roster...)
	sort.Slice(exact, func(i, j int) bool { return exact[i].Host < exact[j].Host })
	for i, h := range exact {
		if !hostID.MatchString(h.Host) || !digest.MatchString(h.BindingDigest) ||
			(i > 0 && exact[i-1].Host == h.Host) {
			return Snapshot{}, ErrInvalid
		}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Snapshot{}, err
	}
	defer tx.Rollback()
	rows := make([]HostRevision, 0, len(exact))
	for _, host := range exact {
		v := HostRevision{RosterHost: host}
		var evidence, actor string
		var ns int64
		err := tx.QueryRowContext(ctx, `SELECT revision, held, evidence, COALESCE(actor,''), recorded_at_ns
			FROM advisory_pressure_hold_v1 WHERE host=? ORDER BY revision DESC LIMIT 1`, host.Host).
			Scan(&v.Revision, &v.Held, &evidence, &actor, &ns)
		if errors.Is(err, sql.ErrNoRows) {
			return Snapshot{}, ErrUninitialized
		}
		if err != nil {
			return Snapshot{}, err
		}
		if v.Revision <= 0 || v.Revision > maxRevisions || v.Held != (v.Revision%2 == 1) || ns <= 0 ||
			!digest.MatchString(evidence) || (v.Held && actor != "") || (!v.Held && !digest.MatchString(actor)) {
			return Snapshot{}, ErrInvalid
		}
		rows = append(rows, v)
	}
	body, err := json.Marshal(struct {
		Version string
		Hosts   []HostRevision
	}{"advisory-pressure-hold-snapshot-v1", rows})
	if err != nil {
		return Snapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{sha256.Sum256(body), rows}, nil
}
