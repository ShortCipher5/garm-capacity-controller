package garmmanagement

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// Distinct request and dispatch domains keep historical legacy results out of
// this lane and prevent the legacy ResolvePool entry point from submitting a
// possibly-sent strict operation again. No route calls this qualification seam.
const conditionalOnlyDispatch = "conditional-only/v1"

// RequiresOriginalPoolSettingsReceipt identifies the strict conditional lane
// from its committed dispatch. It reports a recovery requirement, never that
// a write was sent, a receipt exists, or any action is permitted. A current
// readback and the experimental PATCH-replay action do not satisfy it.
func RequiresOriginalPoolSettingsReceipt(intent Intent) bool {
	if intent.Kind != "pool" || (intent.State != "pending" && intent.State != "unknown") {
		return false
	}
	var dispatch poolDispatch
	return json.Unmarshal(intent.Dispatch, &dispatch) == nil &&
		dispatch.API == conditionalOnlyDispatch && dispatch.ETag != "" && dispatch.Fingerprint != "" &&
		bytes.Equal(intent.Dispatch, encoded(dispatch))
}

// updatePoolConditionalOnly is a private, standalone path for a future
// independently qualified repository settings adapter. Counterpart API support,
// writer exclusion and operational authority still require installed proof.
// This helper neither activates pools nor changes routes, provider enrolment,
// labels or scope. It makes at most one conditional dispatch; no readback,
// replay-only response, or legacy write can resolve an uncertain operation.
func (m *Manager) updatePoolConditionalOnly(ctx context.Context, requestID string, ref garmapi.EntityRef, id, expected string, update garmapi.PoolUpdate, reason string) (garmapi.SettingsResult, error) {
	var none garmapi.SettingsResult
	if ctx == nil || ctx.Err() != nil || m == nil || m.remote == nil || m.journal == nil {
		return none, garmapi.ErrManagementUnsafe
	}
	if ref.Kind != garmapi.EntityKindRepository {
		return none, garmapi.ErrConditionalScopeUnsupported
	}
	if !validUUID(ref.ID) || update.Enabled != nil || update.Tags != nil ||
		(update.Priority == nil && update.MaxRunners == nil && update.MinIdleRunners == nil) {
		return none, garmapi.ErrManagementUnsafe
	}
	if err := m.conditional.CheckPoolSettingsWriteScope(ref, id); err != nil {
		return none, err
	}
	if m.conditional.ManagementIdentity() != m.remote.ManagementIdentity() {
		return none, garmapi.ErrManagementUnsafe
	}
	// Own the exact accepted patch, including fields present at their current
	// values. The immutable request hash also commits to the reviewed repository.
	own := func(value *uint64) *uint64 {
		if value == nil {
			return nil
		}
		v := *value
		return &v
	}
	patch := garmapi.PoolSettingsPatch{Priority: own(update.Priority), MaxRunners: own(update.MaxRunners), MinIdleRunners: own(update.MinIdleRunners)}
	update = garmapi.PoolUpdate{Priority: patch.Priority, MaxRunners: patch.MaxRunners, MinIdleRunners: patch.MinIdleRunners}
	hash, err := requestHash(requestID, id, expected, conditionalOnlyDispatch, reason, struct {
		Repository string
		Patch      garmapi.PoolSettingsPatch
	}{ref.ID, patch})
	if err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return none, err
	}
	defer m.leave()
	replayResult := func(raw json.RawMessage) (garmapi.SettingsResult, error) {
		var result garmapi.SettingsResult
		if json.Unmarshal(raw, &result) != nil || result.ETag == "" || !bytes.Equal(raw, encoded(result)) {
			return none, ErrJournal
		}
		return result, nil
	}
	if result, exists, err := m.journal.replay(ctx, requestID, hash); err != nil {
		return none, err
	} else if exists {
		return replayResult(result)
	}
	pending, err := m.journal.Pending(ctx)
	if err != nil {
		return none, err
	}
	if len(pending) != 0 {
		return none, ErrBlocked
	}
	before, err := m.remote.Pool(ctx, id)
	if err != nil {
		return none, err
	}
	if before.ID != id || before.RepositoryID != ref.ID || before.Fingerprint != expected {
		return none, garmapi.ErrManagementConflict
	}
	if err := conditionalPoolGuards(update, before); err != nil {
		return none, err
	}
	current, err := m.conditional.GetConditionalSettings(ctx, ref, id)
	if err != nil {
		return none, err
	}
	if current.Settings != strictPoolTuple(before) {
		return none, garmapi.ErrManagementConflict
	}
	desired := before
	if patch.Priority != nil {
		desired.Priority = *patch.Priority
	}
	if patch.MaxRunners != nil {
		desired.MaxRunners = *patch.MaxRunners
	}
	if patch.MinIdleRunners != nil {
		desired.MinIdleRunners = *patch.MinIdleRunners
	}
	dispatch := poolDispatch{API: conditionalOnlyDispatch, Update: update, ETag: current.ETag, Fingerprint: expected}
	intent := Intent{RequestID: requestID, Kind: "pool", Target: id, Reason: reason, Before: encoded(before), Desired: encoded(desired), Dispatch: encoded(dispatch)}
	replay, err := m.journal.begin(ctx, intent, hash, expected)
	if err != nil {
		return none, err
	}
	if replay != nil {
		return replayResult(replay)
	}

	got, writeErr := m.conditional.PatchConditionalSettingsOnce(ctx, ref, id, current.ETag, requestID, patch)
	want := strictPoolTuple(desired)
	if writeErr != nil || got.Replay != nil || got.Settings == nil || got.Settings.Settings != want ||
		(want != current.Settings && got.Settings.ETag == current.ETag) {
		// Even a rejection after we attempted dispatch cannot be resolved here
		// without the separately qualified original-operation contract.
		return none, m.complete(requestID, nil, garmapi.ErrManagementOutcomeUnknown)
	}
	if err := m.complete(requestID, *got.Settings, nil); err != nil {
		return none, err
	}
	return *got.Settings, nil
}

func strictPoolTuple(pool garmapi.ManagedPool) garmapi.PoolSettings {
	return garmapi.PoolSettings{Priority: pool.Priority, MaxRunners: pool.MaxRunners, MinIdleRunners: pool.MinIdleRunners}
}
