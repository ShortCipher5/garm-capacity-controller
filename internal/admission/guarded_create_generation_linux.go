//go:build linux

package admission

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedCreateDispatchRequest is bound by the authenticated owner role.
// OwnerScope comes from the exact sealed guarded daemon identity, not the job.
type GuardedCreateDispatchRequest struct {
	ClaimID       string `json:"claim_id"`
	PermitID      string `json:"permit_id"`
	RequestDigest string `json:"request_digest"`
	OwnerScope    string `json:"owner_scope"`
}

type GuardedCreateDispatchGrant struct {
	Request             GuardedCreateDispatchRequest `json:"request"`
	DomainID            string                       `json:"domain_id"`
	PolicyDigest        string                       `json:"policy_digest"`
	EnrolledGeneration  int64                        `json:"enrolled_generation"`
	ReconciliationEpoch int64                        `json:"reconciliation_epoch"`
	GrantedAt           time.Time                    `json:"granted_at"`
}

// CommitGuardedCreateDispatch is an experimental final commit gate. It checks
// current central enrollment and reconciliation epoch and irreversibly consumes
// the original generation before any native call. It never changes enrollment,
// activates a successor or replays a burned grant. A copied owner key before
// the first grant and joint rollback of authority and owner are separate gates.
func (s *SQLiteStore) CommitGuardedCreateDispatch(ctx context.Context, owner NativeOwnerAuthority, in GuardedCreateDispatchRequest) (GuardedCreateDispatchGrant, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || !bindingFingerprint(in.ClaimID) || !bindingFingerprint(in.RequestDigest) || !bindingFingerprint(in.OwnerScope) {
		return GuardedCreateDispatchGrant{}, ErrNativeOperation
	}
	var out GuardedCreateDispatchGrant
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.now()
		claim, err := nativeOperationRecord(tx, in.ClaimID)
		if err != nil || claim.PermitID != in.PermitID || claim.Step != NativeCreateStopped || claim.RequestDigest != in.RequestDigest {
			return ErrNativeOperation
		}
		envelope, err := validateNativeOperationParent(tx, owner, claim.PermitID, claim.EnvelopeDigest, claim.ParentClaimID, now)
		if err != nil {
			return err
		}
		binding, err := nativeDomainRecord(tx, envelope.DomainBindingSequence)
		if err != nil {
			return ErrNativeOperation
		}
		host, err := scanHostBinding(tx.QueryRow("SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at FROM host_bindings WHERE host=?", binding.Spec.Host).Scan)
		if err != nil || host.Sequence != binding.Spec.HostBindingSequence || host.Sequence != envelope.HostBindingSequence {
			return ErrNativeOperation
		}
		scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{
			"native-owner-create-dispatch/v1", binding.Spec.DomainID, host.ServerKeyFingerprint,
			host.OriginFingerprint, host.ScopeFingerprint, binding.Spec.PolicyDigest, binding.Spec.OwnerServerLeaf,
		}, "\x00")))
		if in.OwnerScope != scope {
			return ErrNativeOperation
		}
		// The lane is deliberately single-CREATE for this enrolled domain.
		// A distinct valid step from a second owner journal cannot pass, even
		// if both copies are bound to the same enrolled certificate.
		revision, stopped, burned, err := guardedCreateMode(tx, binding.Spec.DomainID)
		if err != nil || burned {
			return ErrNativeOperation
		}
		if stopped {
			return ErrGuardedCreateStopped
		}
		// A delayed envelope from before/during a pause never becomes fresh on
		// resume, regardless of wall clock or prior owner-local checkpoints.
		if revision != 0 {
			var boundAt int64
			if err := tx.QueryRow("SELECT record_sequence FROM native_executions WHERE permit_id=?", claim.PermitID).Scan(&boundAt); err != nil || boundAt <= revision {
				return ErrGuardedCreateStopped
			}
		}
		if err := sqliteAudit(tx, guardedCreateBurned, binding.Spec.DomainID, now); err != nil {
			return err
		}
		if err := sqliteAudit(tx, "guarded_native_create_step", claim.ID, now); err != nil {
			return err
		}
		out = GuardedCreateDispatchGrant{Request: in, DomainID: binding.Spec.DomainID, PolicyDigest: binding.Spec.PolicyDigest,
			EnrolledGeneration: binding.Sequence, ReconciliationEpoch: envelope.ReconciliationEpoch, GrantedAt: now.UTC()}
		return nil
	})
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = ctx.Err()
		}
		return GuardedCreateDispatchGrant{}, err
	}
	return out, nil
}
