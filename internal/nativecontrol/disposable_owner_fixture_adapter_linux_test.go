//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
)

const disposableOwnerFixtureOptIn = "GARM_QUALIFY_DISPOSABLE_PROTECTED_OWNER"

var errDisposableOwnerFixtureUnavailable = errors.New("protected owner qualification requires explicitly approved disposable host and authentic fixture inputs")

// disposableOwnerFixtureInputs must be built on the disposable host by the
// fixture's privileged factory, not reconstructed from JSON or caller paths.
type disposableOwnerFixtureInputs struct {
	api                 *nativeapi.Client
	policy              nativeapi.Policy
	claims              *ClaimClient
	quota               *nativequota.Reader
	pools               *nativequota.PoolReader
	serverTLS, claimTLS *tls.Config
	controllerLeaf      string

	store     *admission.SQLiteStore
	ownerAuth *tls.ConnectionState // from the actual ledger-side mTLS exchange
	committer nativecontroller.DisposableStopCommitter
	source    *demandrepair.CIHealthSource
}

type disposableOwnerFixture struct {
	server *http.Server // real guard handlers; this helper never starts it
	owner  *executionOwner
	inputs disposableOwnerFixtureInputs
}

func configuredDisposableOwnerFixture(ctx context.Context, inputs disposableOwnerFixtureInputs) (*disposableOwnerFixture, error) {
	return openDisposableOwnerFixture(ctx, os.Getenv(disposableOwnerFixtureOptIn), inputs)
}

func openDisposableOwnerFixture(ctx context.Context, optIn string, in disposableOwnerFixtureInputs) (*disposableOwnerFixture, error) {
	if optIn != "approved-isolated-host" || ctx == nil || ctx.Err() != nil || in.store == nil || in.store.RuntimeLineageBound() || !in.committer.BoundTo(in.store) ||
		in.api == nil || in.claims == nil || in.quota == nil || in.pools == nil || in.serverTLS == nil || in.claimTLS == nil ||
		in.source == nil || in.source.SourceID() == "" || in.ownerAuth == nil || !hash(fingerprint(in.claimTLS)) || !peer(in.ownerAuth, fingerprint(in.claimTLS)) {
		return nil, errDisposableOwnerFixtureUnavailable
	}
	server, owner, err := newExecutionServerAndOwner(in.api, in.policy, in.claims, in.quota, in.pools, in.serverTLS, in.claimTLS, in.controllerLeaf)
	if err != nil {
		return nil, err
	}
	return &disposableOwnerFixture{server: server, owner: owner, inputs: in}, nil
}

// qualifyOriginal is called only once the fixture has actually guarded
// CREATE/bootstrap/START and attached the canonical original runner binding.
// The terminal hook may corroborate completion/root fence and request the
// canonical retirement intent using the same source; it cannot supply a seal,
// a STOP result or a payload. No installed service calls this method.
func (f *disposableOwnerFixture) qualifyOriginal(ctx context.Context, permit string, jobID int64, terminal func(context.Context, demandrepair.JobLifecycleObservation) error) error {
	if f == nil || ctx == nil || ctx.Err() != nil || !permitID(permit) || jobID <= 0 || terminal == nil {
		return errDisposableOwnerFixtureUnavailable
	}
	in := f.inputs
	if !in.committer.BoundTo(in.store) || in.source == nil || f.owner == nil {
		return errDisposableOwnerFixtureUnavailable
	}
	stage, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	b, err := in.store.LookupNativeRunnerBinding(stage, permit)
	if err != nil || b.PermitID != permit || b.ResourceID == "" || b.Runner.RunnerID <= 0 || b.Instance.Repository == "" {
		return errDisposableOwnerFixtureUnavailable
	}
	registration, err := in.store.OpenNativeCounterRegistration(stage, permit, b.ResourceID, in.source)
	if err != nil {
		return err
	}
	defer registration.Revoke()
	if err := runDisposableOwnerQualification(stage, f.owner, in.store, in.ownerAuth, permit, registration, in.committer, func(ctx context.Context) error {
		witness, err := in.source.ResolveExactRunnerActive(ctx, b.Instance.Repository, jobID, b.Runner.RunnerID, b.Runner.Name)
		if err != nil || ctx.Err() != nil {
			return errObservedLifecycle
		}
		job, ok := witness.Observation(in.source)
		if !ok || job.Record().Status != "in_progress" || job.Record().ExactJob == nil || job.Record().JobID != jobID {
			return errObservedLifecycle
		}
		if err := in.store.RecordNativeJob(ctx, permit, job); err != nil {
			return err
		}
		return terminal(ctx, job)
	}); err != nil {
		return err
	}
	return in.store.CheckDisposableNeutralAttempt(stage, in.ownerAuth, permit, in.source)
}
