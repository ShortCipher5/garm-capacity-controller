//go:build linux

package tier1writer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type GuardedDirOwnerServerConfig struct {
	Listener         net.Listener
	TLS              *tls.Config
	WriterLeaf       string
	OwnerClientLeaf  string
	NativeServerName string
}

// ServeFreshGuardedDirOwner serves an allocation of the original private
// birth. The caller must have a real, independently confined pool birth and
// a lease source before starting this listener.
func ServeFreshGuardedDirOwner(ctx context.Context, birth nativeapi.FreshGuardedDirPool, policy nativeapi.Policy,
	images *nativeapi.RunnerImages, owner GuardedDirNativeOwnerConfig, server GuardedDirOwnerServerConfig) error {
	if ctx == nil || ctx.Err() != nil || server.Listener == nil || server.TLS == nil || len(server.TLS.Certificates) != 1 ||
		len(server.TLS.Certificates[0].Certificate) == 0 || server.TLS.ClientCAs == nil ||
		!isHexLen(server.WriterLeaf, 32) || !isHexLen(server.OwnerClientLeaf, 32) ||
		server.WriterLeaf == server.OwnerClientLeaf || owner.Writer == nil || owner.Writer.http == nil {
		return ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		return ErrUnavailable
	}
	fingerprint := LeafFingerprint(leaf)
	if fingerprint == server.WriterLeaf || fingerprint == server.OwnerClientLeaf {
		return ErrUnavailable
	}
	transport, ok := owner.Writer.http.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || len(transport.TLSClientConfig.Certificates) != 1 ||
		len(transport.TLSClientConfig.Certificates[0].Certificate) == 0 ||
		nativeidentity.Fingerprint(transport.TLSClientConfig.Certificates[0].Certificate[0]) != server.OwnerClientLeaf {
		return ErrUnavailable
	}
	identity := birth.Identity()
	if !identity.Valid() || identity.ServerName() != server.NativeServerName {
		return ErrUnavailable
	}
	a := owner.Allocation
	if a.StorageLayout == nativeidentity.DirCapsuleLayout {
		if err := owner.CurrentGeneration.WithCurrent(ctx, a, func(ctx context.Context) error {
			return birth.BootstrapRunnerImage(ctx, policy, images)
		}); err != nil {
			return err
		}
	} else if err := birth.BootstrapRunnerImage(ctx, policy, images); err != nil {
		return err
	}
	native, err := birth.Attach(ctx, a, policy)
	if err != nil {
		return err
	}
	defer native.Close()
	owner.Native = native
	dispatch, err := NewGuardedDirNativeOwner(owner)
	if err != nil {
		return err
	}
	identityHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := verifiedTLS13ChainLeaf(r.TLS)
		challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		if peer == nil || !equalDigest(LeafFingerprint(peer), server.WriterLeaf) ||
			r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.RawPath != "" ||
			(r.URL.Path != nativeidentity.OwnerEpochPath && r.URL.Path != nativeidentity.Path) ||
			r.Header.Get(nativeidentity.OwnerEpochHeader) != a.OwnerIncarnation ||
			r.Header.Get(nativeidentity.OwnerEpochScopeHeader) != a.OwnerScopeSHA256 || !dispatch.originalScope(r.Context()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set(nativeidentity.OwnerEpochHeader, a.OwnerIncarnation)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, a.OwnerScopeSHA256)
		if r.URL.Path == nativeidentity.Path {
			writeJSON(w, http.StatusOK, nativeidentity.Descriptor{DomainID: a.DomainID, PolicyDigest: a.PolicyDigest,
				OwnerClientLeaf: server.OwnerClientLeaf, OwnerServerLeaf: fingerprint, NativeServerKey: a.NativeServerKey,
				NativeOrigin: a.NativeOrigin, NativeScope: a.NativeScope, NativeServerName: identity.ServerName(),
				NativeServerVersion: nativeidentity.DirIncusVersion})
			return
		}
		record := nativeidentity.OwnerEpochRecord{Version: nativeidentity.OwnerEpochVersion, DomainID: a.DomainID, PolicyDigest: a.PolicyDigest,
			OwnerClientLeaf: server.OwnerClientLeaf, OwnerServerLeaf: fingerprint, ScopeSHA256: a.OwnerScopeSHA256, Incarnation: a.OwnerIncarnation,
			Challenge: challenge, NativeServerKey: a.NativeServerKey, NativeOrigin: a.NativeOrigin, NativeScope: a.NativeScope,
			NativeServerName: identity.ServerName(), NativeServerVersion: nativeidentity.DirIncusVersion}
		if !record.Valid() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, record)
	})
	trust := &tls.Config{Certificates: server.TLS.Certificates, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: server.TLS.ClientCAs.Clone(),
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	h := &http.Server{TLSConfig: trust, Handler: GuardedDirOwnerHandler(identityHandler, dispatch, server.WriterLeaf),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
		case <-finished:
			return
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = h.Shutdown(shutdown)
		_ = h.Close()
	}()
	err = h.ServeTLS(server.Listener, "", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
