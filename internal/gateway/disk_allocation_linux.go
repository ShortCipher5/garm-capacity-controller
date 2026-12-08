package gateway

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"time"
)

// ObserveDiskAllocation joins the *original* GARM row/preparation and known
// create operation with a fresh, authenticated running row and Incus incarnation.
// No new placement, mutation, grant, retirement or claim about a future job.
func (f *Facade) ObserveDiskAllocation(ctx context.Context, host, key string) (diskallocation.Receipt, error) {
	none := diskallocation.Receipt{}
	if f == nil || f.preparationSource == nil || !diskallocation.Hash(key) {
		return none, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	birth, e := f.store.LookupCreateEvidence(ctx, key)
	if e != nil || birth.Request.Host != host {
		return none, ErrUnavailable
	}
	orig, e := f.store.LookupOriginalPreparation(ctx, key)
	if e != nil || orig.Request != birth.Request || orig.RecordSequence <= 0 || orig.HostBindingSequence != birth.HostBindingSequence {
		return none, ErrUnavailable
	}
	sub := birth.Observation.Identity.Subject
	if sub.ControllerID != f.controller || sub.Project == "" || orig.Original.Name != sub.Name || orig.Original.PoolID != sub.PoolID {
		return none, ErrUnavailable
	}
	a, e := f.preparationAuthority(sub.PoolID, orig.Source.ClientFingerprint)
	if e != nil || a != orig.Source {
		return none, ErrUnavailable
	}
	exact := func() bool {
		// Pool ownership is mutable independently of the runner row. Check it
		// on both sides of the Incus read, just like the row and dispatch.
		if f.checkPreparationPool(ctx, orig.Original, a) != nil {
			return false
		}
		bindings, e := f.store.ReadOnboardingBindings(ctx)
		if e != nil {
			return false
		}
		b, ok := bindings[host]
		if !ok || b.Sequence != birth.HostBindingSequence || b.ServerKeyFingerprint != sub.BackendKeyFingerprint || b.OriginFingerprint != sub.OriginFingerprint || b.ScopeFingerprint != sub.ScopeFingerprint || b.ServerName != sub.ServerName || b.ServerVersion != sub.ServerVersion {
			return false
		}
		d, e := f.store.LookupDispatchReadOnly(ctx, key)
		if e != nil || d.State != "confirmed" || d.OperationID != birth.Observation.OperationID || d.ResourceID != sub.Name || d.HostBindingSequence != birth.HostBindingSequence || d.OriginalPreparationSequence != orig.RecordSequence {
			return false
		}
		row, e := f.observeOriginalPreparation(ctx, orig)
		return e == nil && row.ProviderID == sub.Name && row.State == "running"
	}
	if !exact() {
		return none, ErrUnavailable
	}
	backend, ok := f.hosts[host].(createEvidenceBackend)
	if !ok {
		return none, ErrUnavailable
	}
	now, e := backend.ObserveInstanceIdentity(ctx, incusapi.IdentityExpectation{Name: sub.Name, ControllerID: sub.ControllerID, PoolID: sub.PoolID, ReservationKey: key, CPUMillis: sub.CPUMillis, RAMMiB: sub.RAMMiB})
	if e != nil || !now.Valid() || now.Observation().InstanceStatus != 103 || now.Observation().Subject != sub || !exact() || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	return diskallocation.Receipt{Controller: sub.ControllerID, Pool: sub.PoolID, Host: host, Reservation: key, Operation: birth.Observation.OperationID, StockInstance: orig.Original.InstanceID, Project: sub.Project, Instance: sub.Name, UUID: sub.UUID, Generation: sub.Generation, Created: sub.CreatedAt, Server: sub.ServerName, Version: sub.ServerVersion, ServerSPKI: sub.BackendKeyFingerprint}, nil
}
