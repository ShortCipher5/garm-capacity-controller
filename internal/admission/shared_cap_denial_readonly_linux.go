//go:build linux

package admission

import (
	"context"
	"database/sql"
	"time"
)

const SharedGroupCapReadOnlyObservationKind = "read_only_later_observation"

// SharedGroupCapReadOnlyObservation is a strictly non-mutating, physically
// read-only (PRAGMA query_only) observation of whether a single grant candidate
// is currently blocked exclusively by a named ServerGroup's runner limit while
// all CPU/RAM/disk/global/host/pool/repo budgets fit.
//
// Because it runs in a read-only snapshot rather than inside a refusing write
// transaction, it is explicitly labeled as a later observation (ObservationKind
// == SharedGroupCapReadOnlyObservationKind), never proof of an earlier atomic
// refusal and never capable of issuing a grant if the slot freed in between.
type SharedGroupCapReadOnlyObservation struct {
	ObservationKind         string                         `json:"observation_kind"`
	ReadOnly                bool                           `json:"read_only"`
	AuditSequence           int64                          `json:"audit_sequence"`
	MatchesDecisionSequence bool                           `json:"matches_decision_sequence"`
	PolicyRevision          int64                          `json:"policy_revision"`
	GroupID                 string                         `json:"group_id"`
	RequestedRunners        int64                          `json:"requested_runners"`
	GroupRunnerLimit        int64                          `json:"group_runner_limit"`
	ChargedGroupRunners     int64                          `json:"charged_group_runners"`
	ChargedGlobalRunners    int64                          `json:"charged_global_runners"`
	ChargedHostRunners      int64                          `json:"charged_host_runners"`
	ChargedPoolRunners      int64                          `json:"charged_pool_runners"`
	OccupyingRunner         BrokerGrantDenialChargedRunner `json:"occupying_runner,omitempty"`
	OccupyingRunnerBound    bool                           `json:"occupying_runner_bound"`
	ObservedAt              time.Time                      `json:"observed_at"`
}

// ObserveSharedGroupCapDenialReadOnly evaluates candidate in a physically
// read-only SQLite transaction (mode=ro, _query_only=true). It NEVER writes
// grants, audit rows, or reservations, even if the shared slot becomes free
// before this observation runs. expectedOccupyingRequestKey must be the exact
// charged reservation request_key (never a runner name or dispatch permit ID).
func (s *SQLiteStore) ObserveSharedGroupCapDenialReadOnly(ctx context.Context, candidate BrokerGrantSpec, policyRevision, decisionSequence int64, expectedOccupyingRequestKey string) (SharedGroupCapReadOnlyObservation, bool, error) {
	return s.observeSharedGroupCapDenialReadOnly(ctx, candidate, policyRevision, decisionSequence, expectedOccupyingRequestKey, "")
}

// ObserveSharedGroupCapDenialForLineage additionally requires the independently
// pinned active v33 lineage in the very read transaction that produces the
// observation. It does not qualify the installed build or detect a restored
// copy of the same lineage.
func (s *SQLiteStore) ObserveSharedGroupCapDenialForLineage(ctx context.Context, candidate BrokerGrantSpec, policyRevision, decisionSequence int64, expectedOccupyingRequestKey, expectedLineageID string) (SharedGroupCapReadOnlyObservation, bool, error) {
	if !nonZeroDigest(expectedLineageID) {
		return SharedGroupCapReadOnlyObservation{}, false, ErrTier1WriterAuthority
	}
	return s.observeSharedGroupCapDenialReadOnly(ctx, candidate, policyRevision, decisionSequence, expectedOccupyingRequestKey, expectedLineageID)
}

func (s *SQLiteStore) observeSharedGroupCapDenialReadOnly(ctx context.Context, candidate BrokerGrantSpec, policyRevision, decisionSequence int64, expectedOccupyingRequestKey, expectedLineageID string) (SharedGroupCapReadOnlyObservation, bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return SharedGroupCapReadOnlyObservation{}, false, ErrBrokerGrant
	}
	var out SharedGroupCapReadOnlyObservation
	var denied bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if expectedLineageID != "" && (!s.ActiveTier1WriterBound() || s.runtimeID != expectedLineageID ||
			sqliteRuntimeIdentity(tx.QueryRow, expectedLineageID) != nil) {
			return ErrTier1WriterAuthority
		}
		if err := s.requireBrokerAuthority(tx); err != nil {
			return err
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		now := s.now()
		if !ready || epoch == int64(1<<63-1) || !sqliteObservationsFresh(config, now) {
			return ErrReconciliation
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		if policy.Revision != policyRevision || policy.Revision == 0 {
			return nil
		}
		var auditSeq int64
		if err := tx.QueryRow("SELECT COALESCE(MAX(sequence),0) FROM audit").Scan(&auditSeq); err != nil {
			return err
		}
		reservations, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		inventory, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		allocated, err := sqliteAllocationsWithGrants(tx, config, reservations, inventory, released)
		if err != nil {
			return err
		}
		shared, err := s.readSharedAdmission(tx, policy, allocated)
		if err != nil || shared == nil {
			return err
		}
		bindings, err := sqliteHostBindings(tx, config)
		if err != nil {
			return err
		}
		hostCfg, hostOK := config.Hosts[candidate.Host]
		poolCfg, poolOK := config.Pools[candidate.Authority.PoolID]
		hostBind, bindOK := bindings[candidate.Host]
		if !hostOK || !poolOK || !bindOK ||
			hostCfg.Mode != "enabled" || !hostCfg.Healthy ||
			!contains(poolCfg.Hosts, candidate.Host) ||
			hostBind.Sequence != candidate.HostBindingSequence ||
			candidate.Resources.Runners != 1 {
			return nil
		}
		if !shared.permitsExecution(candidate.Authority.PoolID, candidate.Execution, &candidate.Authority) ||
			!shared.permitsCharge(candidate.Authority.PoolID, candidate.Resources, candidate.Resources.Runners, allocated.Pools[candidate.Authority.PoolID].Runners) ||
			!shared.permitsHost(candidate.Authority.PoolID, candidate.Host, hostBind.Sequence, config) {
			return nil
		}
		if !allocated.fitsHeavy(candidate.Host, hostCfg, candidate.Resources) || !fits(allocated.Global, candidate.Resources, config.Global) ||
			!fits(allocated.Hosts[candidate.Host], candidate.Resources, hostCfg.Budget) ||
			!fits(allocated.Pools[candidate.Authority.PoolID], candidate.Resources, poolCfg.Budget) {
			return nil
		}
		// If the group currently permits the candidate (for example, A's slot
		// freed between decision and observation), report no denial and NEVER
		// issue a grant.
		if shared.permitsGroup(candidate.Authority.PoolID, candidate.Host, allocated, candidate.Resources) {
			return nil
		}
		groupID, chargedGroup, groupLimit, onlyRunnerLimit := namedGroupRunnerLimitOnly(shared, candidate, allocated)
		if !onlyRunnerLimit {
			return nil
		}
		chargedRunner, bound := boundChargedGroupRunner(shared, groupID, expectedOccupyingRequestKey, reservations, inventory, released, allocated)
		if bound {
			chargedRunner.ObservedAt = now.UTC()
		}
		out = SharedGroupCapReadOnlyObservation{
			ObservationKind:         SharedGroupCapReadOnlyObservationKind,
			ReadOnly:                true,
			AuditSequence:           auditSeq,
			MatchesDecisionSequence: decisionSequence > 0 && auditSeq == decisionSequence,
			PolicyRevision:          policy.Revision,
			GroupID:                 groupID,
			RequestedRunners:        candidate.Resources.Runners,
			GroupRunnerLimit:        groupLimit,
			ChargedGroupRunners:     chargedGroup,
			ChargedGlobalRunners:    allocated.Global.Runners,
			ChargedHostRunners:      allocated.Hosts[candidate.Host].Runners,
			ChargedPoolRunners:      allocated.Pools[candidate.Authority.PoolID].Runners,
			OccupyingRunner:         chargedRunner,
			OccupyingRunnerBound:    bound,
			ObservedAt:              now.UTC(),
		}
		denied = true
		return nil
	})
	if err != nil {
		return SharedGroupCapReadOnlyObservation{}, false, err
	}
	return out, denied, nil
}
