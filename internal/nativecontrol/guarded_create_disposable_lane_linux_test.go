package nativecontrol

import (
	"context"
	"crypto/tls"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"net/http"
)

// makeDisposableClaims installs only the three CREATE claim routes on an
// unbound test ledger. This code is absent from every non-test build. Enrollment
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
	sv, e := NewClaimServer(s, creds)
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
		if r.URL.Path == guardedCreateDispatchPath {
			auth, err := admission.AuthenticateNativeOwner(r.TLS)
			if err != nil {
				http.Error(w, "verified owner required", http.StatusUnauthorized)
				return
			}
			(&guardedCreateClaimLane{store: s}).serve(w, r, auth)
			return
		}
		h.ServeHTTP(w, r)
	})
	return sv, nil
}
