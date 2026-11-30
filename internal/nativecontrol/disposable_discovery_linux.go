//go:build linux && guardedqualification

package nativecontrol

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"net/http"
)

// This lab discovery listener can run before owner enrollment; it does not
// construct an execution server, consume a journal, or listen on any socket.
func NewDisposableCapsuleDiscovery(ctx context.Context, api *nativeapi.Client, pins nativeapi.GuardedCapsulePins, serverCred, claimCred *tls.Config, controller string) (*http.Server, error) {
	// Preserve existing exact TLS/role restrictions even though the canonical
	// handler below gets replaced with the more restrictive GET-only one.
	s, e := NewOwnerServer(api, serverCred, claimCred, controller)
	if e != nil {
		return nil, e
	}
	if _, e = api.ObserveGuardedCapsule(ctx, pins); e != nil {
		return nil, ErrControl
	}
	serverLeaf, clientLeaf := fingerprint(serverCred), fingerprint(claimCred)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !peer(r.TLS, controller) {
			http.Error(w, "controller authentication required", 401)
			return
		}
		if r.Method != "GET" || r.URL.Path != nativeidentity.Path || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		id, e := api.ObserveGuardedCapsule(r.Context(), pins)
		if e != nil {
			http.Error(w, "guarded capsule observation unavailable", 503)
			return
		}
		desc := nativeidentity.Descriptor{DomainID: id.DomainID(), PolicyDigest: pins.Policy, OwnerClientLeaf: clientLeaf, OwnerServerLeaf: serverLeaf, NativeServerKey: id.ServerKey(), NativeOrigin: id.Origin(), NativeScope: id.Scope(), NativeServerName: id.ServerName(), NativeServerVersion: id.ServerVersion()}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(desc)
	})
	return s, nil
}
