package admission

import (
	"context"
	"database/sql"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

// NativeCounterLaunch is a local join between the original immutable stock
// registration, verified bootstrap, and fixed-file read of the retained
// protected guest. It is a launch-intent prerequisite, never proof of job
// acceptance, worker lifetime, exclusive interval or release eligibility.
type NativeCounterLaunch struct {
	read         func() (nativeapi.ProtectedLaunchFacts, bool)
	registration *counterRegistrationState
}

func (o NativeCounterLaunch) Facts() (nativeapi.ProtectedLaunchFacts, bool) {
	if o.read == nil {
		return nativeapi.ProtectedLaunchFacts{}, false
	}
	return o.read()
}

// CorroborateCounterLaunch requires both existing opaque local handles. This
// deliberately adds no transport for exchanging them across an owner/ledger
// process boundary. Neither an arbitrary record nor a prepared payload alone
// can substitute for the original authenticated stock registration.
func (s *SQLiteStore) CorroborateCounterLaunch(ctx context.Context, r NativeCounterRegistration, observation nativeapi.ProtectedLaunchObservation) (NativeCounterLaunch, error) {
	var none NativeCounterLaunch
	if ctx == nil || ctx.Err() != nil || s == nil || r.state == nil || r.state.store != s {
		return none, ErrNativeJob
	}
	b := r.state
	registrationCurrent := func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.ctx.Err() == nil && ctx.Err() == nil && !b.revoked && !b.completed && !s.closed.Load() && !s.poisoned.Load()
	}
	f, ok := observation.Facts()
	if !ok || !registrationCurrent() {
		return none, ErrNativeJob
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		binding, err := nativeRunnerBinding(tx, b.permit)
		if err != nil || binding.ResourceID != b.resource || binding.Runner.RunnerID != b.runner ||
			binding.StockSourceIdentity != b.stockSource || binding.Instance.ID != b.row || binding.Instance.Pool != b.pool {
			return ErrNativeJob
		}
		boot, err := nativeBootstrapReceipt(tx, b.permit)
		if err != nil || boot.Record.Outcome != "verified" || boot.Record.ResourceID != b.resource || boot.Record.EnvelopeDigest != binding.EnvelopeDigest {
			return ErrNativeJob
		}
		start, err := nativeOperationByStep(tx, b.permit, NativeStart)
		if err != nil {
			return ErrNativeJob
		}
		success, err := nativeReceiptRecord(tx, start.ID, "succeeded")
		if err != nil || success.Record.ResourceID != b.resource || success.Record.EnvelopeDigest != binding.EnvelopeDigest ||
			!counterLaunchMatches(f, binding, boot.Record.NativeName, boot.Record.LaunchSHA256, start.ClaimedAt) {
			return ErrNativeJob
		}
		envelope, _, err := nativeEnvelopeRecord(tx, b.permit)
		if err != nil {
			return ErrNativeJob
		}
		_, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil || !ready || epoch != envelope.ReconciliationEpoch {
			return ErrNativeJob
		}
		// A stale registration handle cannot make a terminal native record
		// look like a live start. Read both canonical and audit evidence.
		var terminal bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM native_job_observations WHERE permit_id=? AND state='completed') OR EXISTS(SELECT 1 FROM audit WHERE request_key=? AND kind='native_job_completed')", b.permit, b.permit).Scan(&terminal) != nil || terminal {
			return ErrNativeJob
		}
		return nil
	})
	if err != nil {
		return none, ErrNativeJob
	}
	out := NativeCounterLaunch{registration: b, read: func() (nativeapi.ProtectedLaunchFacts, bool) {
		// Never enter the store while rechecking a local observation.
		got, ok := observation.Facts()
		if !ok || got != f || !registrationCurrent() {
			return nativeapi.ProtectedLaunchFacts{}, false
		}
		return f, true
	}}
	if _, ok := out.Facts(); !ok {
		return none, ErrNativeJob
	}
	return out, nil
}

func counterLaunchMatches(f nativeapi.ProtectedLaunchFacts, b NativeRunnerBinding, name, launchHash string, start time.Time) bool {
	return f.ResourceID == b.ResourceID && f.RunnerAgentID == b.Runner.RunnerID && f.RunnerAgentID == b.Instance.AgentID &&
		f.DomainID == b.DomainID && f.PolicyDigest == b.PolicyDigest && f.NativeName == name && name == b.Instance.Name &&
		f.ManifestSHA256 == launchHash && bindingFingerprint(launchHash) && f.BootID != "" && f.StartTicks > 0 && f.CgroupInode != 0 &&
		!start.IsZero() && !f.IntentAt.Before(start) && !f.IntentAt.Before(b.BoundAt) && !f.ReadAt.Before(f.IntentAt)
}
