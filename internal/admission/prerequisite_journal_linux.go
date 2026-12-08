//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrPrerequisiteJournalUnavailable = errors.New("prerequisite journal is not installed")
	ErrPrerequisiteNotFound           = errors.New("no exact prerequisite attempt is recorded")
	ErrPrerequisiteAmbiguous          = errors.New("a possibly effective prerequisite or legacy setup attempt is unresolved")
	ErrPrerequisiteConflict           = errors.New("prerequisite attempt identity or immutable journal evidence conflicts")
)

const (
	PrerequisitePending            = "pending"
	PrerequisiteVerifiedApplied    = "verified-applied"
	PrerequisiteVerifiedNoEffect   = "verified-no-effect"
	MaxPrerequisiteJournalJSON     = 1 << 20
	maxPrerequisiteJournalAttempts = 128
)

// PrerequisiteAttemptRef is the exact trusted controller/worker join. The
// random AttemptID originates before approval signing, not from browser input.
type PrerequisiteAttemptRef struct {
	AttemptID      string `json:"attempt_id"`
	TargetID       string `json:"target_id"`
	TargetBinding  string `json:"target_binding"`
	ApprovalSHA256 string `json:"approval_sha256"`
}

// PrerequisiteAttempt contains deliberately opaque signed bytes. It is an
// internal service record, not a browser-facing DTO. Pending includes both
// not-yet-dispatched and possibly-effective attempts; never infer which.
type PrerequisiteAttempt struct {
	Ref            PrerequisiteAttemptRef
	Approval       []byte
	Status         string
	VerifiedResult []byte
	CreatedAt      time.Time
	ResolvedAt     time.Time
}

func prerequisiteBlob(b []byte) (string, bool) {
	if len(b) < 2 || len(b) > MaxPrerequisiteJournalJSON {
		return "", false
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) < 2 || trimmed[0] != '{' || !json.Valid(b) {
		return "", false
	}
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:]), true
}
func prerequisiteDigest(v string) bool {
	return v != "0000000000000000000000000000000000000000000000000000000000000000" && bindingFingerprint(v)
}
func validPrerequisiteTarget(id, binding string) bool {
	return ValidOnboardingProfileID(id) && prerequisiteDigest(binding)
}
func validPrerequisiteRef(r PrerequisiteAttemptRef) bool {
	return validPrerequisiteTarget(r.TargetID, r.TargetBinding) && prerequisiteDigest(r.AttemptID) && prerequisiteDigest(r.ApprovalSHA256)
}
func prerequisiteTime(v string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, v)
	return t, err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == v
}
func prerequisiteTerminalStatus(s string) bool {
	return s == PrerequisiteVerifiedApplied || s == PrerequisiteVerifiedNoEffect
}

const prerequisiteReadSelect = `SELECT a.id,a.target_id,a.target_binding,a.approval_sha256,a.approval,a.created_at,
 r.status,r.result_sha256,r.result,r.resolved_at
 FROM onboarding_prerequisite_attempts a LEFT JOIN onboarding_prerequisite_results r ON r.attempt_id=a.id`

func scanPrerequisiteAttempt(row *sql.Row) (PrerequisiteAttempt, error) {
	var out PrerequisiteAttempt
	var created string
	var status, hash, resolved sql.NullString
	err := row.Scan(&out.Ref.AttemptID, &out.Ref.TargetID, &out.Ref.TargetBinding, &out.Ref.ApprovalSHA256, &out.Approval, &created, &status, &hash, &out.VerifiedResult, &resolved)
	if errors.Is(err, sql.ErrNoRows) {
		return PrerequisiteAttempt{}, ErrPrerequisiteNotFound
	}
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	approval, ok := prerequisiteBlob(out.Approval)
	if !ok || !validPrerequisiteRef(out.Ref) || approval != out.Ref.ApprovalSHA256 {
		return PrerequisiteAttempt{}, ErrPrerequisiteConflict
	}
	out.CreatedAt, ok = prerequisiteTime(created)
	if !ok {
		return PrerequisiteAttempt{}, ErrPrerequisiteConflict
	}
	if !status.Valid {
		if hash.Valid || resolved.Valid || len(out.VerifiedResult) > 0 {
			return PrerequisiteAttempt{}, ErrPrerequisiteConflict
		}
		out.Status = PrerequisitePending
		return out, nil
	}
	digest, ok := prerequisiteBlob(out.VerifiedResult)
	if !ok || !hash.Valid || !resolved.Valid || digest != hash.String || !prerequisiteTerminalStatus(status.String) {
		return PrerequisiteAttempt{}, ErrPrerequisiteConflict
	}
	out.ResolvedAt, ok = prerequisiteTime(resolved.String)
	if !ok || out.ResolvedAt.Before(out.CreatedAt) {
		return PrerequisiteAttempt{}, ErrPrerequisiteConflict
	}
	out.Status = status.String
	return out, nil
}

func readPrerequisiteAttempt(ctx context.Context, tx *sql.Tx, ref PrerequisiteAttemptRef) (PrerequisiteAttempt, error) {
	got, err := scanPrerequisiteAttempt(tx.QueryRowContext(ctx, prerequisiteReadSelect+" WHERE a.id=?", ref.AttemptID))
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	if got.Ref != ref {
		return PrerequisiteAttempt{}, ErrPrerequisiteConflict
	}
	return got, nil
}

func prerequisitePendingForTarget(ctx context.Context, tx *sql.Tx, id, binding string) (PrerequisiteAttempt, error) {
	got, err := scanPrerequisiteAttempt(tx.QueryRowContext(ctx, prerequisiteReadSelect+
		" WHERE r.attempt_id IS NULL AND (a.target_id=? OR a.target_binding=?) ORDER BY a.seq DESC LIMIT 1", id, binding))
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	// A new logical alias or physical pin must not inherit any old bytes. It
	// still sees an unresolved hold, even if it cannot retrieve the old attempt.
	if got.Ref.TargetID != id || got.Ref.TargetBinding != binding {
		return PrerequisiteAttempt{}, ErrPrerequisiteAmbiguous
	}
	return got, nil
}

// CheckLegacyIncusSetupPrerequisiteHoldTx belongs inside the same immediate
// transaction as the legacy BeginIncusSetup insert. Legacy rows lack a
// physical binding, so conservatively exclude all overlapping prerequisite
// effects, not just guessed target aliases. Pristine absent feature is fine;
// partial, corrupted or unavailable metadata cannot authorize execution.
func CheckLegacyIncusSetupPrerequisiteHoldTx(ctx context.Context, tx *sql.Tx) error {
	if ctx == nil || tx == nil || ctx.Err() != nil {
		return ErrDenied
	}
	installed, err := prerequisiteJournalState(ctx, tx)
	if err != nil || !installed {
		return err
	}
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM onboarding_prerequisite_attempts a
 LEFT JOIN onboarding_prerequisite_results r ON r.attempt_id=a.id WHERE r.attempt_id IS NULL)`).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return ErrPrerequisiteAmbiguous
	}
	return nil
}

func checkPrerequisiteLegacySetupTx(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='incus_setup_v1')").Scan(&exists); err != nil || !exists {
		return err
	}
	var pending bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM incus_setup_v1 WHERE status NOT IN ('verified','changed','refused') OR status IS NULL)").Scan(&pending); err != nil {
		return err
	}
	if pending {
		return ErrPrerequisiteAmbiguous
	}
	return nil
}

// BeginPrerequisiteAttempt commits the exact confirmed approval BEFORE remote
// dispatch. Only the successful insertion returns created=true. Replay, lost
// response, ambiguous commit and restart never authorize sending again.
func (s *SQLiteStore) BeginPrerequisiteAttempt(ctx context.Context, targetID, targetBinding, attemptID string, signedApproval []byte) (out PrerequisiteAttempt, created bool, err error) {
	if !s.canUsePrerequisiteJournal(ctx) || !validPrerequisiteTarget(targetID, targetBinding) || !prerequisiteDigest(attemptID) ||
		len(signedApproval) > MaxPrerequisiteJournalJSON {
		return out, false, ErrDenied
	}
	// The caller retains its own byte slice; keep our exact snapshot private.
	approval := bytes.Clone(signedApproval)
	digest, ok := prerequisiteBlob(approval)
	if !ok {
		return out, false, ErrDenied
	}
	ref := PrerequisiteAttemptRef{AttemptID: attemptID, TargetID: targetID, TargetBinding: targetBinding, ApprovalSHA256: digest}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if err := requirePrerequisiteJournal(ctx, tx); err != nil {
			return err
		}
		prior, err := readPrerequisiteAttempt(ctx, tx, ref)
		if err == nil {
			if !bytes.Equal(prior.Approval, approval) {
				return ErrPrerequisiteConflict
			}
			out = prior
			return nil
		}
		if !errors.Is(err, ErrPrerequisiteNotFound) {
			return err
		}
		var duplicate bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM onboarding_prerequisite_attempts WHERE approval_sha256=?)", digest).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate {
			return ErrPrerequisiteConflict
		}
		if _, err := prerequisitePendingForTarget(ctx, tx, targetID, targetBinding); err == nil {
			return ErrPrerequisiteAmbiguous
		} else if !errors.Is(err, ErrPrerequisiteNotFound) {
			return err
		}
		if err := checkPrerequisiteLegacySetupTx(ctx, tx); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM onboarding_prerequisite_attempts").Scan(&count); err != nil {
			return err
		}
		if count >= maxPrerequisiteJournalAttempts {
			return ErrPrerequisiteJournalUnavailable
		}
		now := s.now().UTC()
		if _, ok := prerequisiteTime(now.Format(time.RFC3339Nano)); !ok {
			return ErrPrerequisiteConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onboarding_prerequisite_attempts (id,target_id,target_binding,approval_sha256,approval,created_at)
 VALUES(?,?,?,?,?,?)`, attemptID, targetID, targetBinding, digest, approval, now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "onboarding_prerequisite_approval_committed", attemptID, now); err != nil {
			return err
		}
		out = PrerequisiteAttempt{Ref: ref, Approval: approval, Status: PrerequisitePending, CreatedAt: now}
		created = true
		return nil
	})
	if err != nil {
		return PrerequisiteAttempt{}, false, err
	}
	return out, created, nil
}

// LookupPrerequisiteAttempt retrieves only a completely matching reference.
func (s *SQLiteStore) LookupPrerequisiteAttempt(ctx context.Context, ref PrerequisiteAttemptRef) (out PrerequisiteAttempt, err error) {
	if !s.canUsePrerequisiteJournal(ctx) || !validPrerequisiteRef(ref) {
		return out, ErrDenied
	}
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := requirePrerequisiteJournal(ctx, tx); err != nil {
			return err
		}
		out, err = readPrerequisiteAttempt(ctx, tx, ref)
		return err
	})
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	return out, nil
}

// PendingPrerequisiteAttempt retrieves an unresolved exact target to recover,
// not to resend. If its scope changed, it returns an ambiguity and NO bytes.
func (s *SQLiteStore) PendingPrerequisiteAttempt(ctx context.Context, targetID, targetBinding string) (out PrerequisiteAttempt, err error) {
	if !s.canUsePrerequisiteJournal(ctx) || !validPrerequisiteTarget(targetID, targetBinding) {
		return out, ErrDenied
	}
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := requirePrerequisiteJournal(ctx, tx); err != nil {
			return err
		}
		out, err = prerequisitePendingForTarget(ctx, tx, targetID, targetBinding)
		return err
	})
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	return out, nil
}

// LatestPrerequisiteAttempt provides the exact target's read-only summary
// source after terminal recovery. A conflicting newer unresolved binding is
// always surfaced instead of showing a deceptively successful old attempt.
func (s *SQLiteStore) LatestPrerequisiteAttempt(ctx context.Context, targetID, targetBinding string) (out PrerequisiteAttempt, err error) {
	if !s.canUsePrerequisiteJournal(ctx) || !validPrerequisiteTarget(targetID, targetBinding) {
		return out, ErrDenied
	}
	err = s.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := requirePrerequisiteJournal(ctx, tx); err != nil {
			return err
		}
		out, err = prerequisitePendingForTarget(ctx, tx, targetID, targetBinding)
		if err == nil || !errors.Is(err, ErrPrerequisiteNotFound) {
			return err
		}
		out, err = scanPrerequisiteAttempt(tx.QueryRowContext(ctx, prerequisiteReadSelect+" WHERE a.target_id=? AND a.target_binding=? ORDER BY a.seq DESC LIMIT 1", targetID, targetBinding))
		return err
	})
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	return out, nil
}

// FinishPrerequisiteAttempt must only be called by the trusted recovery path
// AFTER authenticating the worker's immutable terminal evidence for this
// exact attempt. Persistence never upgrades an arbitrary JSON payload into
// authorization; that verifier is the caller's own prerequisite.
func (s *SQLiteStore) FinishPrerequisiteAttempt(ctx context.Context, ref PrerequisiteAttemptRef, status string, verifiedResult []byte) (out PrerequisiteAttempt, err error) {
	if !s.canUsePrerequisiteJournal(ctx) || !validPrerequisiteRef(ref) || !prerequisiteTerminalStatus(status) ||
		len(verifiedResult) > MaxPrerequisiteJournalJSON {
		return out, ErrDenied
	}
	result := bytes.Clone(verifiedResult)
	digest, ok := prerequisiteBlob(result)
	if !ok {
		return out, ErrDenied
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if err := requirePrerequisiteJournal(ctx, tx); err != nil {
			return err
		}
		found, err := readPrerequisiteAttempt(ctx, tx, ref)
		if err != nil {
			return err
		}
		if found.Status != PrerequisitePending {
			if found.Status != status || !bytes.Equal(found.VerifiedResult, result) {
				return ErrPrerequisiteConflict
			}
			out = found
			return nil
		}
		now := s.now().UTC()
		if _, ok := prerequisiteTime(now.Format(time.RFC3339Nano)); !ok || now.Before(found.CreatedAt) {
			return ErrPrerequisiteConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onboarding_prerequisite_results (attempt_id,status,result_sha256,result,resolved_at)
 VALUES(?,?,?,?,?)`, ref.AttemptID, status, digest, result, now.Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "onboarding_prerequisite_terminal_verified", ref.AttemptID, now); err != nil {
			return err
		}
		found.Status = status
		found.ResolvedAt = now
		found.VerifiedResult = result
		out = found
		return nil
	})
	if err != nil {
		return PrerequisiteAttempt{}, err
	}
	return out, nil
}
