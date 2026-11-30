//go:build linux && guardedqualification

package nativecontrol

import (
	"context"
	"crypto/tls"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
	"net/http"
	"sync"
)

// makeDisposableClaims installs only the three CREATE claim routes on an
// unbound lab ledger. This code is absent from ordinary builds. Enrollment
// lookup and a live verified owner TLS peer are both required; these arguments
// cannot create or edit enrollment.
func makeDisposableClaims(ctx context.Context, s *admission.SQLiteStore, binding admission.NativeDomainBinding, creds *tls.Config, expectedServer string) (*http.Server, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.RuntimeLineageBound() || binding.Sequence <= 0 || !hash(expectedServer) || fingerprint(creds) != expectedServer {
		return nil, ErrControl
	}
	actual, e := s.LookupNativeDomainBinding(ctx, binding.Sequence)
	if e != nil || actual.Spec != binding.Spec || actual.Sequence != binding.Sequence || actual.Spec.OwnerClientLeaf == expectedServer || actual.Spec.OwnerServerLeaf == expectedServer {
		return nil, ErrControl
	}
	sv, e := newClaimServer(s, creds, &guardedCreateClaimLane{store: s})
	if e != nil {
		return nil, e
	}
	h := sv.Handler
	sv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !peer(r.TLS, actual.Spec.OwnerClientLeaf) {
			http.Error(w, "enrolled owner required", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || (r.URL.Path != ClaimPath && r.URL.Path != CreateClaimPath && r.URL.Path != guardedCreateDispatchPath) {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	return sv, nil
}

// makeDisposableOwner is for an isolated qualification harness holding the
// actual private native client. It cannot initialize a journal, adopt a daemon,
// select a weaker scope check, or expose ordinary execution routes. After
// Server.Shutdown the caller closes resources with cleanup.
func makeDisposableOwner(ctx context.Context, api *nativeapi.Client, policy nativeapi.Policy, claims *ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, claimTLS *tls.Config, controllerLeaf string, binding admission.NativeDomainBinding, pins nativeapi.GuardedCapsulePins, checkpointPath, journalPath, lineage string) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil || api == nil || claims == nil || binding.Sequence <= 0 || binding.Spec.HostBindingSequence <= 0 || binding.Spec.Controller == "" || binding.Spec.Host == "" || binding.Spec.DomainID != policy.DomainID() || binding.Spec.PolicyDigest != policy.Digest() || binding.Spec.OwnerClientLeaf != fingerprint(claimTLS) || binding.Spec.OwnerServerLeaf != fingerprint(serverTLS) || pins.Domain != binding.Spec.DomainID || pins.Policy != binding.Spec.PolicyDigest {
		return nil, nil, ErrControl
	}
	// Cgroup limits on a conventional standalone daemon are not capsule isolation.
	// Require real device/egress/artifact observations; never substitute the
	// paired declarations or a bare CheckBoundary result for these.
	id, e := api.ObserveGuardedCapsule(ctx, pins)
	if e != nil || !id.Valid() || id.DomainID() != binding.Spec.DomainID {
		return nil, nil, ErrControl
	}
	// A readback alone does not establish one native writer or independent
	// restoration. Preserve the mutation boundary even after verified discovery.
	if api.CheckBoundary(ctx) != nil {
		return nil, nil, ErrControl
	}
	ck, e := openNativeCreateCheckpoint(checkpointPath, binding.Spec.DomainID, binding.Spec.PolicyDigest, binding.Spec.OwnerServerLeaf)
	if e != nil {
		return nil, nil, e
	}
	g, e := openNativeCreateDispatch(ctx, journalPath, lineage, ck, id)
	if e != nil {
		ck.close()
		return nil, nil, e
	}
	var once sync.Once
	close := func() { once.Do(func() { g.close(); ck.close() }) }
	st, e := g.journal.State(ctx)
	if e != nil || st.Epoch != 1 || st.Stopped || st.Accepted != 0 || st.DispatchUnresolved != 0 {
		close()
		return nil, nil, ErrControl
	}
	sv, e := newExecutionServer(api, policy, claims, quota, pools, serverTLS, claimTLS, controllerLeaf, g)
	if e != nil {
		close()
		return nil, nil, e
	}
	return sv, close, nil
}
