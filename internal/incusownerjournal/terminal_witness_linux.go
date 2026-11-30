//go:build linux

package incusownerjournal

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// RecordTerminalWitness preserves corroborated evidence about an exact claimed
// dispatch. It is NOT settlement. In particular it does not change accepted
// intent state, permit a successor/retry, or authorize any capacity release.
func (j *Journal) RecordTerminalWitness(ctx context.Context, witness admission.NativeCreateTerminalWitness) error {
	scope, request, payload, evidence, valid := witness.JournalBinding()
	if !valid {
		return ErrDenied
	}
	return j.recordTerminalWitness(ctx, scope, request, payload, evidence)
}

func (j *Journal) recordTerminalWitness(ctx context.Context, scope, request, payload, evidence string) error {
	if j == nil || ctx == nil || !validDigest(scope) || !validDigest(request) || !validDigest(payload) || !validDigest(evidence) {
		return ErrDenied
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM accepted_intent a JOIN owner_epoch o ON o.id=1
		WHERE o.scope=? AND a.request=? AND a.digest=? AND a.dispatch_claimed=1`, scope, request, payload).Scan(&exists); err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	if exists != 1 {
		return ErrDenied
	}
	var prior string
	err = tx.QueryRowContext(ctx, "SELECT evidence FROM terminal_witness WHERE request=?", request).Scan(&prior)
	switch {
	case err == nil:
		if prior != evidence {
			return ErrDenied
		}
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, "INSERT INTO terminal_witness(request,evidence) VALUES(?,?)", request, evidence); err != nil {
			return errors.Join(ErrJournal, ctx.Err())
		}
	default:
		return errors.Join(ErrJournal, ctx.Err())
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	return ctx.Err()
}
