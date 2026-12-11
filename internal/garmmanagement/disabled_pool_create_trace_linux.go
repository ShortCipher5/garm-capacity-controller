package garmmanagement

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const disabledPoolCreateOperation = "create_disabled_pool"
const disabledPoolCreateCaptureEvent = "disabled_pool_uuid_received"
const disabledPoolCreateTraceAuditLimit = 4096

// DisabledPoolCreateTrace reports only the canonical local trace of one held
// original operation. A captured UUID alone does not prove POST validation,
// and no trace status permits confirmation, recovery, a write, or replay.
type DisabledPoolCreateTrace string

const (
	DisabledPoolCreateTraceUnverified    DisabledPoolCreateTrace = "disabled_pool_create_trace_unverified"
	DisabledPoolCreateTraceNoUUID        DisabledPoolCreateTrace = "disabled_pool_create_no_captured_uuid"
	DisabledPoolCreateTraceCaptured      DisabledPoolCreateTrace = "disabled_pool_create_uuid_captured_post_validation_unproven"
	DisabledPoolCreateTracePostValidated DisabledPoolCreateTrace = "disabled_pool_create_original_post_validated_readback_unconfirmed"
)

// InspectPendingDisabledPoolCreate is an explicit, uninstalled read-only
// foundation. A future authorized caller must supply the independently pinned
// original request and repository IDs, never a slug, row search or user input.
// No UUID/payload is returned, no sources are contacted, and generic Status,
// reconciliation and activation do not call this diagnostic.
func (m *Manager) InspectPendingDisabledPoolCreate(ctx context.Context, requestID, repositoryID string) DisabledPoolCreateTrace {
	refused := DisabledPoolCreateTraceUnverified
	if m == nil || m.journal == nil || m.remote == nil || ctx == nil || ctx.Err() != nil ||
		!originUUID(requestID) || !originUUID(repositoryID) || requestID == repositoryID {
		return refused
	}
	started := time.Now()
	deadline := started.Add(time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Sub(started) < time.Second {
		deadline = started.Add(limit.Sub(started))
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	current := func() bool {
		return m.journal.overviewReadPathMatches() && ctx.Err() == nil && time.Now().Before(deadline)
	}
	if !current() {
		return refused
	}
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return refused
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return refused
	}
	defer tx.Rollback()
	trace := m.inspectPendingPoolTx(ctx, tx, requestID, repositoryID, nil)
	if trace == refused || tx.Commit() != nil || !current() {
		return refused
	}
	return trace
}

type originalPoolPost struct {
	stage                                     StagedPool
	state, hash, reason, poolRecipeID, hostID string
}

func (m *Manager) inspectPendingPoolTx(ctx context.Context, tx *sql.Tx, requestID, repositoryID string, original *originalPoolPost) DisabledPoolCreateTrace {
	refused := DisabledPoolCreateTraceUnverified
	// audit.request_id is unindexed. Bound the whole snapshot before making a
	// complete-history claim. A recent LIMIT could hide contradictory evidence.
	var oversized bool
	if tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT sequence FROM audit ORDER BY sequence LIMIT 1 OFFSET ?)",
		disabledPoolCreateTraceAuditLimit).Scan(&oversized) != nil || oversized || ctx.Err() != nil {
		return refused
	}
	var identity, lineage, state, expected, reason, actualHash string
	var before, desired, result []byte
	var resultNull bool
	err := tx.QueryRowContext(ctx, `SELECT b.identity,j.lineage,i.state,i.expected,i.reason,i.request_hash,
 CASE WHEN length(i.before_json)<=4096 THEN i.before_json END,
 CASE WHEN length(i.desired_json)<=65536 THEN i.desired_json END,
 CASE WHEN length(i.result_json)<=8192 THEN i.result_json END,i.result_json IS NULL
 FROM intents i JOIN binding b ON b.id=1 JOIN journal_identity j ON j.id=1
 WHERE i.request_id=? AND i.target=? AND i.kind='repository' AND i.role='management'
 AND i.dispatch_json IS NULL AND i.state IN ('pending','unknown')`, requestID, repositoryID).
		Scan(&identity, &lineage, &state, &expected, &reason, &actualHash, &before, &desired, &result, &resultNull)
	if err != nil || !validJournalLineage(identity) || identity != m.remote.ManagementIdentity() ||
		!validJournalLineage(lineage) || lineage != m.journal.Lineage() || !validJournalLineage(expected) {
		return refused
	}
	var plan disabledPoolIntent
	var prior garmapi.ManagedRepository
	if json.Unmarshal(desired, &plan) != nil || plan.Operation != disabledPoolCreateOperation ||
		plan.Protocol != garmapi.DisabledPoolProtocol(plan.Spec) || !bytes.Equal(encoded(plan), desired) ||
		json.Unmarshal(before, &prior) != nil || prior.ID != repositoryID || prior.Fingerprint != expected || !bytes.Equal(encoded(prior), before) {
		return refused
	}
	canonicalSpec, err := garmapi.CanonicalDisabledPoolSpec(plan.Spec)
	if err != nil || !bytes.Equal(encoded(canonicalSpec), encoded(plan.Spec)) {
		return refused
	}
	hash, err := requestHash(requestID, repositoryID, expected, "repository", reason, plan)
	if err != nil || hash != actualHash {
		return refused
	}
	captured := false
	var got StagedPool
	if resultNull {
		if state != "pending" {
			return refused
		}
	} else {
		if json.Unmarshal(result, &got) != nil {
			return refused
		}
		captured = originUUID(got.PoolID)
		if (!captured && (got.PoolID != "" || state == "pending")) ||
			(captured && (got.PoolID == requestID || got.PoolID == repositoryID)) {
			return refused
		}
		want := StagedPool{ProviderName: canonicalSpec.ProviderName, ManagementIdentity: identity, JournalLineage: lineage,
			Protocol: plan.Protocol, RequestID: requestID, PoolID: got.PoolID, RepositoryID: repositoryID,
			SpecFingerprint: garmapi.DisabledPoolSpecFingerprint(canonicalSpec), RouteRequired: true}
		if got != want || !bytes.Equal(encoded(want), result) {
			return refused
		}
	}
	validated, complete := disabledPoolCreateTraceEvents(ctx, tx, requestID, result, captured, state == "unknown")
	if !complete || ctx.Err() != nil {
		return refused
	}
	if validated {
		if original != nil {
			*original = originalPoolPost{stage: got, state: state, hash: hash, reason: reason, poolRecipeID: plan.PoolRecipeID, hostID: plan.HostID}
		}
		return DisabledPoolCreateTracePostValidated
	}
	if captured {
		return DisabledPoolCreateTraceCaptured
	}
	return DisabledPoolCreateTraceNoUUID
}

func disabledPoolCreateTraceEvents(ctx context.Context, tx *sql.Tx, requestID string, result []byte, captured, unknown bool) (validated, complete bool) {
	rows, err := tx.QueryContext(ctx, `SELECT kind,CASE WHEN length(observation_json)<=8192 THEN observation_json END,
 observation_json IS NULL FROM audit WHERE request_id=? ORDER BY sequence`, requestID)
	if err != nil {
		return false, false
	}
	defer rows.Close()
	initial, seenCapture, seenValidated, seenUnknown := false, false, false, false
	for rows.Next() {
		var kind string
		var observation []byte
		var null bool
		if err := rows.Scan(&kind, &observation, &null); err != nil {
			return false, false
		}
		switch kind {
		case "intent_committed":
			if initial || !null {
				return false, false
			}
			initial = true
		case disabledPoolCreateCaptureEvent:
			if !initial || !captured || seenCapture || seenUnknown || null || !bytes.Equal(observation, result) {
				return false, false
			}
			seenCapture = true
		case disabledPoolCreateValidatedPostEvent:
			if !seenCapture || seenValidated || seenUnknown || null || !bytes.Equal(observation, result) {
				return false, false
			}
			seenValidated = true
		case "unknown":
			if !initial || !unknown || seenCapture != captured || seenUnknown || null || !bytes.Equal(observation, result) {
				return false, false
			}
			seenUnknown = true
		case "observed_other":
			// Old generic reconciliation could append this after a repo GET.
			// It provides no evidence for the CREATE and cannot fill any gap.
			if !initial {
				return false, false
			}
		default:
			return false, false
		}
	}
	return seenValidated, rows.Err() == nil && initial && seenCapture == captured && seenUnknown == unknown
}
