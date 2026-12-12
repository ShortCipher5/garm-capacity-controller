package garmmanagement

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const DisabledPoolProtocol = garmapi.NativeDisabledPoolProtocol

const disabledPoolCreateValidatedPostEvent = "disabled_pool_original_post_validated_v1"

// StagedPool is durable creation evidence only. A confirmed disabled readback is
// not route enrollment, admission readiness or an enable permit.
type StagedPool struct {
	ProviderName       string `json:"provider_name"`
	Generation         uint64 `json:"generation"`
	PoolFingerprint    string `json:"pool_fingerprint,omitempty"`
	ManagementIdentity string `json:"management_identity"`
	JournalLineage     string `json:"journal_lineage"`
	Protocol           string `json:"protocol"`
	RequestID          string `json:"request_id"`
	PoolID             string `json:"pool_id"`
	RepositoryID       string `json:"repository_id"`
	SpecFingerprint    string `json:"spec_fingerprint"`
	DisabledReadback   bool   `json:"disabled_readback"`
	RouteRequired      bool   `json:"route_required"`
	RouteInstalled     bool   `json:"route_installed"`
	ActivationAllowed  bool   `json:"activation_allowed"`
}
type disabledPoolRemote interface {
	DisabledPoolCreationEnabled() bool
	PostDisabledRepoPool(context.Context, string, string, garmapi.DisabledPoolSpec) (garmapi.DisabledPoolReceipt, error)
	VerifyDisabledRepoPool(context.Context, garmapi.DisabledPoolReceipt, garmapi.DisabledPoolSpec) (garmapi.ManagedPool, error)
}
type disabledPoolIntent struct {
	Operation    string                   `json:"operation"`
	Protocol     string                   `json:"protocol"`
	Spec         garmapi.DisabledPoolSpec `json:"spec"`
	PoolRecipeID string                   `json:"pool_recipe_id,omitempty"`
	HostID       string                   `json:"host_id,omitempty"`
}

// capturePoolReceipt preserves the exact intent's UUID before a subsequent
// GET or client timeout. The extra audit event is only from the original typed
// response on the configured concrete client, never from current GET fields.
// Neither observation settles the operation or releases the pending slot.
func (j *Journal) capturePoolReceipt(ctx context.Context, intent Intent, hash, expected string, result StagedPool, client *garmapi.ManagementClient, receipt garmapi.DisabledPoolReceipt, spec garmapi.DisabledPoolSpec, postErr error) error {
	id := intent.RequestID
	if !validUUID(result.PoolID) || !validUUID(result.RepositoryID) || result.RepositoryID != intent.Target || result.RequestID != id ||
		result.Protocol != garmapi.DisabledPoolProtocol(spec) || result.ProviderName != spec.ProviderName ||
		!validJournalLineage(result.SpecFingerprint) || result.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(spec) ||
		result.JournalLineage != j.Lineage() || !validJournalLineage(result.ManagementIdentity) ||
		result.Generation != 0 || result.DisabledReadback || result.PoolFingerprint != "" || !result.RouteRequired || result.RouteInstalled || result.ActivationAllowed {
		return ErrJournal
	}
	validatedPost := postErr == nil && originUUID(result.PoolID) && result.PoolID != id && result.PoolID != result.RepositoryID &&
		client != nil && client.ManagementIdentity() == result.ManagementIdentity &&
		client.MatchesValidatedDisabledPoolPost(receipt, result.PoolID, result.RepositoryID, expected, spec)
	payload := encoded(result)
	// Keep both original acknowledgements for inspection. A native UUID
	// already captured by another request cannot confirm the current stage.
	var duplicate bool
	err := j.transaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit WHERE kind=? AND request_id<>?
 AND json_extract(CAST(observation_json AS TEXT),'$.pool_id')=?)`, disabledPoolCreateCaptureEvent, id, result.PoolID).Scan(&duplicate); err != nil {
			return err
		}
		update, err := tx.Exec(`UPDATE intents SET result_json=?,updated_at=?
 WHERE request_id=? AND request_hash=? AND target=? AND kind='repository' AND role='management'
 AND expected=? AND reason=? AND before_json=? AND desired_json=? AND dispatch_json IS NULL
 AND state='pending' AND result_json IS NULL
 AND EXISTS(SELECT 1 FROM binding WHERE id=1 AND identity=?)
 AND EXISTS(SELECT 1 FROM journal_identity WHERE id=1 AND lineage=?)`,
			payload, timestamp(), id, hash, intent.Target, expected, intent.Reason, []byte(intent.Before), []byte(intent.Desired),
			result.ManagementIdentity, result.JournalLineage)
		if err != nil {
			return ErrJournal
		}
		n, err := update.RowsAffected()
		if err != nil || n != 1 || audit(tx, id, disabledPoolCreateCaptureEvent, payload) != nil {
			return ErrJournal
		}
		if validatedPost && audit(tx, id, disabledPoolCreateValidatedPostEvent, payload) != nil {
			return ErrJournal
		}
		return nil
	})
	if err == nil && duplicate {
		return ErrOutcomeUnknown
	}
	return err
}

// CreateDisabledPool is a typed experimental library foundation, not an admin
// route. Spec must come from a fixed trusted template. It NEVER enables a pool,
// changes client allowlists, installs an admission route, or retries a POST.
// Repository-kind intents target the repository subresource, explicitly recording
// operation=create_disabled_pool; this shares the existing global stop barrier.
func (m *Manager) CreateDisabledPool(ctx context.Context, requestID, repositoryID, expected string, spec garmapi.DisabledPoolSpec, reason string) (StagedPool, error) {
	return m.createDisabledPool(ctx, requestID, repositoryID, expected, spec, reason, disabledPoolDispatchChecks{})
}

type disabledPoolDispatchChecks struct {
	poolRecipeID, hostID string
	// reprove runs network-backed source checks after durable reservation, but
	// before the writer performs its final exact repository read.
	reprove func(context.Context) error
	// local runs at the transport cutoff. It must not perform remote I/O.
	local func(context.Context) error
}

func (m *Manager) createDisabledPool(ctx context.Context, requestID, repositoryID, expected string, spec garmapi.DisabledPoolSpec, reason string, checks disabledPoolDispatchChecks) (StagedPool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return StagedPool{}, err
	}
	defer m.leave()
	remote, ok := m.remote.(disabledPoolRemote)
	if !ok || !remote.DisabledPoolCreationEnabled() {
		return StagedPool{}, garmapi.ErrManagementDisabled
	}
	owned, err := garmapi.CanonicalDisabledPoolSpec(spec)
	if err != nil {
		return StagedPool{}, err
	}
	protocol := garmapi.DisabledPoolProtocol(owned)
	desired := disabledPoolIntent{Operation: disabledPoolCreateOperation, Protocol: protocol, Spec: owned,
		PoolRecipeID: checks.poolRecipeID, HostID: checks.hostID}
	hash, err := requestHash(requestID, repositoryID, expected, "repository", reason, desired)
	if err != nil {
		return StagedPool{}, err
	}
	decodeRecorded := func(raw json.RawMessage) (StagedPool, error) {
		return m.decodeRecordedStage(raw, requestID, repositoryID, owned)
	}
	if raw, exists, err := m.journal.replay(ctx, requestID, hash); err != nil {
		return StagedPool{}, err
	} else if exists {
		return decodeRecorded(raw)
	}
	before, err := m.remote.Repository(ctx, repositoryID)
	if err != nil || before.Fingerprint != expected {
		// Another writer may have confirmed this same intent during the read. Do
		// not misreport its historical confirmation as a new preflight failure.
		if raw, exists, replayErr := m.journal.replay(ctx, requestID, hash); replayErr != nil {
			return StagedPool{}, replayErr
		} else if exists {
			return decodeRecorded(raw)
		}
		if err != nil {
			return StagedPool{}, err
		}
		return StagedPool{}, garmapi.ErrManagementConflict
	}
	intent := Intent{RequestID: requestID, Kind: "repository", Target: repositoryID, Reason: reason, Before: encoded(before), Desired: encoded(desired)}
	replayed, err := m.journal.begin(ctx, intent, hash, expected)
	if err != nil {
		return StagedPool{}, err
	}
	if replayed != nil {
		return decodeRecorded(replayed)
	}
	result := StagedPool{Protocol: protocol, ProviderName: owned.ProviderName, ManagementIdentity: m.remote.ManagementIdentity(), JournalLineage: m.journal.Lineage(), RequestID: requestID, RepositoryID: repositoryID, SpecFingerprint: garmapi.DisabledPoolSpecFingerprint(owned), RouteRequired: true}
	var receipt garmapi.DisabledPoolReceipt
	var remoteErr error
	if checks.reprove == nil && checks.local == nil {
		receipt, remoteErr = remote.PostDisabledRepoPool(ctx, repositoryID, expected, owned)
	} else {
		client, concrete := m.remote.(*garmapi.ManagementClient)
		remoteErr = garmapi.ErrManagementNotDispatched
		if concrete && checks.reprove != nil && checks.local != nil && ctx.Err() == nil &&
			checks.reprove(ctx) == nil && ctx.Err() == nil {
			// Never fall back: only the local check can run between the
			// writer's final exact repository fingerprint read and POST.
			receipt, remoteErr = client.PostDisabledRepoPoolGuarded(ctx, repositoryID, expected, owned, checks.local)
		}
	}
	if receipt.PoolID() != "" {
		result.PoolID = receipt.PoolID()
		persist, finish := context.WithTimeout(context.Background(), 5*time.Second)
		// A wrapper may support the existing staging path, but cannot mint
		// the separate provenance record for its underlying client.
		client, _ := m.remote.(*garmapi.ManagementClient)
		captureErr := m.journal.capturePoolReceipt(persist, intent, hash, expected, result, client, receipt, owned, remoteErr)
		finish()
		if errors.Is(captureErr, ErrOutcomeUnknown) {
			remoteErr = garmapi.ErrManagementOutcomeUnknown
		} else if captureErr != nil {
			return StagedPool{}, ErrOutcomeUnknown
		}
	}
	if remoteErr == nil {
		if result.PoolID == "" || receipt.RepositoryID() != repositoryID || receipt.SpecFingerprint() != result.SpecFingerprint {
			remoteErr = garmapi.ErrManagementOutcomeUnknown
		} else {
			var pool garmapi.ManagedPool
			pool, remoteErr = remote.VerifyDisabledRepoPool(ctx, receipt, owned)
			if remoteErr == nil && (pool.ID != result.PoolID || pool.RepositoryID != repositoryID || pool.ProviderName != owned.ProviderName || pool.Enabled || pool.MinIdleRunners != 0 || !validJournalLineage(pool.Fingerprint)) {
				remoteErr = garmapi.ErrManagementOutcomeUnknown
			}
			result.DisabledReadback = remoteErr == nil
			if remoteErr == nil {
				result.Generation = pool.Generation
				result.PoolFingerprint = pool.Fingerprint
			}
		}
	}
	state := "confirmed"
	if remoteErr != nil {
		state = "unknown"
		if result.PoolID == "" && (errors.Is(remoteErr, garmapi.ErrManagementDisabled) || errors.Is(remoteErr, garmapi.ErrManagementConflict) || errors.Is(remoteErr, garmapi.ErrManagementUnsafe) || errors.Is(remoteErr, garmapi.ErrManagementNotDispatched)) {
			state = "rejected"
		}
	}
	persist, finish := context.WithTimeout(context.Background(), 5*time.Second)
	defer finish()
	if m.journal.finish(persist, requestID, state, encoded(result)) != nil {
		return StagedPool{}, ErrOutcomeUnknown
	}
	if state == "unknown" {
		return StagedPool{}, ErrOutcomeUnknown
	}
	if remoteErr != nil {
		return StagedPool{}, remoteErr
	}
	return result, nil
}

func (m *Manager) decodeRecordedStage(raw json.RawMessage, requestID, repositoryID string, owned garmapi.DisabledPoolSpec) (StagedPool, error) {
	var result StagedPool
	if json.Unmarshal(raw, &result) != nil || result.Protocol != garmapi.DisabledPoolProtocol(owned) || result.ManagementIdentity != m.remote.ManagementIdentity() || result.JournalLineage != m.journal.Lineage() || result.RequestID != requestID || result.RepositoryID != repositoryID || !validUUID(result.PoolID) || result.SpecFingerprint != garmapi.DisabledPoolSpecFingerprint(owned) || result.ProviderName != owned.ProviderName || !validJournalLineage(result.PoolFingerprint) || !result.DisabledReadback || !result.RouteRequired || result.RouteInstalled || result.ActivationAllowed {
		return StagedPool{}, ErrJournal
	}
	return result, nil
}
