//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
)

const (
	guardedCreateStopped = "guarded_native_create_stopped"
	guardedCreateResumed = "guarded_native_create_resumed"
	guardedCreateBurned  = "guarded_native_create_burned"
)

var ErrGuardedCreateStopped = errors.New("guarded native CREATE stopped by operator")

// GuardedCreateStopState is local admission state for one exact enrolled
// generation. A burned grant is conservatively treated as possibly delivered;
// it is not a completion, drain or release receipt.
type GuardedCreateStopState struct {
	BindingSequence int64
	Revision        int64
	Epoch           int64
	Stopped         bool
	GrantBurned     bool
}

func guardedCreateMode(tx *sql.Tx, domain string) (revision int64, stopped, burned bool, err error) {
	var kind string
	err = tx.QueryRow(`SELECT sequence,kind FROM audit
WHERE request_key=? AND kind IN (?,?) ORDER BY sequence DESC LIMIT 1`,
		domain, guardedCreateStopped, guardedCreateResumed).Scan(&revision, &kind)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, err
	}
	err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_key=?)",
		guardedCreateBurned, domain).Scan(&burned)
	return revision, kind == guardedCreateStopped, burned, err
}

func (s *SQLiteStore) GuardedCreateStopStatus(ctx context.Context, bindingSequence int64) (GuardedCreateStopState, error) {
	return s.guardCreateStop(ctx, bindingSequence, nil, false)
}

// ChangeGuardedCreateStop is for the trusted operator owning the existing
// central ledger. No provider or general admin HTTP route exposes it.
// It performs no network/Incus/GARM call. Use the reviewed status as the
// compare-and-swap value. After a lost response, inspect before retrying.
// A burned one-shot generation cannot be resumed by this method, even if
// termination were independently proved: only new reviewed enrollment could
// start a different generation. No prior claim is replayed.
func (s *SQLiteStore) ChangeGuardedCreateStop(ctx context.Context, reviewed GuardedCreateStopState, stop bool) (GuardedCreateStopState, error) {
	return s.guardCreateStop(ctx, reviewed.BindingSequence, &reviewed, stop)
}

func (s *SQLiteStore) guardCreateStop(ctx context.Context, bindingSequence int64, reviewed *GuardedCreateStopState, stop bool) (GuardedCreateStopState, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || bindingSequence <= 0 {
		return GuardedCreateStopState{}, ErrNativeOperation
	}
	var out GuardedCreateStopState
	readOrWrite := s.transaction
	if reviewed == nil {
		readOrWrite = s.readTransaction
	}
	err := readOrWrite(ctx, func(tx *sql.Tx) error {
		binding, err := nativeDomainRecord(tx, bindingSequence)
		if err != nil {
			return err
		}
		revision, stopped, burned, err := guardedCreateMode(tx, binding.Spec.DomainID)
		if err != nil {
			return err
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		out = GuardedCreateStopState{BindingSequence: bindingSequence, Revision: revision, Epoch: epoch, Stopped: stopped, GrantBurned: burned}
		if reviewed == nil {
			return nil
		}
		if *reviewed != out {
			return ErrNativeOperation
		}
		if stop == stopped {
			return nil
		}
		now := s.now()
		kind := guardedCreateStopped
		if !stop {
			host, found := config.Hosts[binding.Spec.Host]
			if burned || !ready || !sqliteObservationsFresh(config, now) || !found || !host.Healthy || host.Mode != "enabled" {
				return ErrNativeOperation
			}
			// Ready and unexpired does not prove that reconciliation ran
			// after the operator stopped this exact generation.
			var completed int64
			if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(sequence),0) FROM audit WHERE kind='reconciliation_completed'").Scan(&completed); err != nil || completed <= revision {
				return ErrNativeOperation
			}
			current, err := scanHostBinding(tx.QueryRow("SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at FROM host_bindings WHERE host=?", binding.Spec.Host).Scan)
			if err != nil || current.Sequence != binding.Spec.HostBindingSequence {
				return ErrNativeOperation
			}
			kind = guardedCreateResumed
		}
		out.Revision, err = nativeAuditSequence(tx, kind, binding.Spec.DomainID, now)
		out.Stopped = stop
		return err
	})
	if err != nil {
		return GuardedCreateStopState{}, err
	}
	if err := ctx.Err(); err != nil {
		return GuardedCreateStopState{}, err
	}
	return out, nil
}
