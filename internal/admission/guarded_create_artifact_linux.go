package admission

import (
	"context"
	"database/sql"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// GuardedCreateArtifactAssessment describes a historical snapshot. An absent
// grant in a backup cannot rule out a newer grant or lost acknowledgement.
type GuardedCreateArtifactAssessment struct {
	ArtifactKind         string                 `json:"artifact_kind"`
	Historical           bool                   `json:"historical"`
	State                GuardedCreateStopState `json:"snapshot"`
	ActivationAuthorized bool                   `json:"activation_authorized"`
	RequiredAction       string                 `json:"required_action"`
}

func AssessGuardedCreateArtifact(ctx context.Context, source, identityFile string, generation int64, domain, owner, policy string) (GuardedCreateArtifactAssessment, error) {
	if generation <= 0 || !bindingFingerprint(domain) || !bindingFingerprint(owner) || !bindingFingerprint(policy) {
		return GuardedCreateArtifactAssessment{}, ErrDenied
	}
	if _, err := sqliteRuntimePrivatePath(identityFile, true); err != nil {
		return GuardedCreateArtifactAssessment{}, ErrRuntimeLineage
	}
	raw, err := securefiles.Read(identityFile, 65)
	if err != nil {
		return GuardedCreateArtifactAssessment{}, ErrRuntimeLineage
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if !bindingFingerprint(id) {
		return GuardedCreateArtifactAssessment{}, ErrRuntimeLineage
	}
	path, err := sqliteRuntimePrivatePath(source, true)
	if err != nil {
		return GuardedCreateArtifactAssessment{}, ErrRuntimeLineage
	}
	out := GuardedCreateArtifactAssessment{Historical: true}
	reader := &SQLiteStore{path: path}
	err = reader.readTransaction(ctx, func(tx *sql.Tx) error {
		var actual string
		if tx.QueryRowContext(ctx, "SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&actual, &out.ArtifactKind) != nil ||
			actual != id || (out.ArtifactKind != "archive" && out.ArtifactKind != "restored") {
			return ErrRuntimeLineage
		}
		b, err := nativeDomainRecord(tx, generation)
		if err != nil || b.Spec.DomainID != domain || b.Spec.OwnerClientLeaf != owner || b.Spec.PolicyDigest != policy {
			return ErrDenied
		}
		revision, stopped, burned, err := guardedCreateMode(tx, domain)
		if err != nil {
			return err
		}
		_, _, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		out.State = GuardedCreateStopState{BindingSequence: generation, Revision: revision, Epoch: epoch, Stopped: stopped, GrantBurned: burned}
		out.RequiredAction = "keep_scheduling_stopped_reconcile_against_newer_authoritative_history"
		if burned {
			out.RequiredAction = "retain_original_charge_do_not_replay_burned_grant"
		}
		return nil
	})
	if err != nil {
		return GuardedCreateArtifactAssessment{}, err
	}
	return out, nil
}
