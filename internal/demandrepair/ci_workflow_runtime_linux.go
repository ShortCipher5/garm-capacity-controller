package demandrepair

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const ciWorkflowRefreshInterval = time.Minute
const ciWorkflowRefreshTimeout = 5 * time.Second

// A future, separately reviewed owner entry point may compose this runtime.
// No gateway, command, listener, config parser or public route calls it.
type ciWorkflowRuntimeConfig struct {
	enabled                         bool
	oidc                            ciOIDCEnrollment
	workflowID                      int64
	pins                            []ciWorkflowFilePin
	actionRef, contentsRef          string
	resolveActions, resolveContents CredentialResolver
	githubTrust, serverTrust        *tls.Config
	relaySPKI                       [sha256.Size]byte
	ledgerPath, ledgerLineage       string
}

type ciWorkflowRuntime struct {
	server            *http.Server // prepared only; this package never binds or serves a socket
	life              context.Context
	cancel            context.CancelFunc
	enrollment        *ciMetadataEnrollment
	keys              atomic.Pointer[ciOIDCKeys]
	actions           *GitHubClient
	files             *ciWorkflowFileReader
	store             *ciMetadataReceiptStore
	refreshDone, done chan struct{}
	mu                sync.Mutex
	closing           bool
	active            sync.WaitGroup
	stop              sync.Once
	stopErr           error // read only after done closes
}

func newCIWorkflowRuntime(ctx context.Context, c ciWorkflowRuntimeConfig) (*ciWorkflowRuntime, error) {
	return buildCIWorkflowRuntime(ctx, c, ciFetchOIDCKeys, ciWorkflowRefreshInterval)
}

func buildCIWorkflowRuntime(ctx context.Context, c ciWorkflowRuntimeConfig, fetch func(context.Context) (*ciOIDCKeys, error), interval time.Duration) (*ciWorkflowRuntime, error) {
	if !c.enabled {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || fetch == nil || interval <= 0 ||
		c.relaySPKI == [sha256.Size]byte{} || c.actionRef == c.contentsRef || c.oidc.Repo.Host != "github.com" {
		return nil, ErrObservation
	}
	inbound, err := ciWorkflowTransportTLS(c.serverTrust)
	if err != nil {
		return nil, ErrObservation
	}
	actions, err := NewCIHealthGitHub(ciDefinitionGitHubAPI, "github.com", c.actionRef, c.resolveActions, c.githubTrust, []Repository{c.oidc.Repo.Repository})
	if err != nil {
		return nil, ErrObservation
	}
	success := false
	defer func() {
		if !success {
			actions.Close()
		}
	}()
	source, err := NewCIHealthSource(actions, []CIRepository{c.oidc.Repo})
	if err != nil {
		return nil, ErrObservation
	}
	files, err := newCIWorkflowFileReader(ciDefinitionGitHubAPI, "github.com", c.contentsRef, c.resolveContents, c.githubTrust, c.pins)
	if err != nil {
		return nil, ErrObservation
	}
	defer func() {
		if !success {
			files.Close()
		}
	}()
	gate := new(ciMetadataEnrollment)
	if gate.replace(ciMetadataEnrollmentConfig{SourceID: source.id, WorkflowID: c.workflowID, OIDC: c.oidc, Files: c.pins}) != nil {
		return nil, ErrObservation
	}
	// Only the operator's provisioned store with its pinned lineage may open.
	// An unattended restart cannot adopt a new/replaced store.
	store, err := openCIMetadataReceiptStore(ctx, c.ledgerPath, c.ledgerLineage)
	if err != nil {
		return nil, ErrObservation
	}
	defer func() {
		if !success {
			_ = store.close()
		}
	}()
	keys, err := ciWorkflowFetchKeySnapshot(ctx, fetch)
	if err != nil {
		return nil, ErrObservation
	}
	life, cancel := context.WithCancel(context.Background()) // cancel only after revocation
	r := &ciWorkflowRuntime{life: life, cancel: cancel, enrollment: gate, actions: actions, files: files, store: store, refreshDone: make(chan struct{}), done: make(chan struct{})}
	r.keys.Store(keys)
	handler, err := newCIWorkflowSubmissionHandler(true, source, files, &r.keys, gate, store)
	if err != nil || ctx.Err() != nil {
		cancel()
		return nil, ErrObservation
	}
	r.server = ciWorkflowPrivateServer(inbound, life, r.wrap(c.relaySPKI, handler))
	success = true
	go r.refresh(fetch, interval)
	go func() {
		select {
		case <-ctx.Done():
			r.requestStop()
		case <-r.done:
		}
	}()
	return r, nil
}

func ciWorkflowTransportTLS(input *tls.Config) (*tls.Config, error) {
	if input == nil || input.ClientCAs == nil || len(input.Certificates) != 1 || input.InsecureSkipVerify || input.KeyLogWriter != nil ||
		input.GetConfigForClient != nil || input.GetCertificate != nil || input.VerifyPeerCertificate != nil || input.VerifyConnection != nil {
		return nil, ErrObservation
	}
	old := input.Certificates[0]
	if len(old.Certificate) == 0 || len(old.Certificate) > 8 {
		return nil, ErrObservation
	}
	signer, ok := old.PrivateKey.(crypto.Signer)
	if !ok || signer == nil {
		return nil, ErrObservation
	}
	chain := make([][]byte, len(old.Certificate))
	for i, b := range old.Certificate {
		if len(b) == 0 || len(b) > 64<<10 {
			return nil, ErrObservation
		}
		chain[i] = bytes.Clone(b)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		return nil, ErrObservation
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, ErrObservation
	}
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, key) {
		return nil, ErrObservation
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: signer, Leaf: leaf}},
		ClientCAs: input.ClientCAs.Clone(), ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
	}, nil
}

func ciWorkflowPrivateServer(trust *tls.Config, life context.Context, handler http.Handler) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	s := &http.Server{Addr: "127.0.0.1:0", Handler: handler, TLSConfig: trust, Protocols: protocols,
		BaseContext: func(net.Listener) context.Context { return life }, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: ciWorkflowSubmissionTimeout + 5*time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 40 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	s.SetKeepAlivesEnabled(false)
	return s
}

// Server.Addr is only a default listen address. A later owner may supply a
// listener to Serve or ServeTLS, so fence the addresses net/http obtained from
// the actual connection. Do not use Host, Forwarded or relay-supplied headers.
func ciWorkflowLoopbackTransport(req *http.Request) bool {
	local, ok := req.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || local == nil || local.Zone != "" || local.Port <= 0 || local.Port > 65535 {
		return false
	}
	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	ip, ok := netip.AddrFromSlice(local.IP)
	if !ok || ip.Unmap() != loopback {
		return false
	}
	peer, err := netip.ParseAddrPort(req.RemoteAddr)
	return err == nil && peer.Port() != 0 && peer.Addr() == loopback
}

func (r *ciWorkflowRuntime) wrap(spki [sha256.Size]byte, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		reject := func() { w.Header().Set("Cache-Control", "no-store"); w.WriteHeader(http.StatusNotFound) }
		state := req.TLS
		if !ciWorkflowLoopbackTransport(req) || state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != spki {
			reject()
			return
		}
		good := false
		for _, chain := range state.VerifiedChains {
			if len(chain) > 0 && chain[0].Equal(state.PeerCertificates[0]) {
				good = true
				break
			}
		}
		r.mu.Lock()
		if !good || r.closing || r.life.Err() != nil {
			r.mu.Unlock()
			reject()
			return
		}
		r.active.Add(1)
		r.mu.Unlock()
		defer r.active.Done()
		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()
		stop := context.AfterFunc(r.life, cancel)
		defer stop()
		inner.ServeHTTP(w, req.WithContext(ctx))
	})
}

func ciWorkflowKeySnapshotCurrent(keys *ciOIDCKeys, now time.Time) bool {
	return keys != nil && len(keys.keys) > 0 && !keys.fetched.IsZero() && !now.Before(keys.fetched) && now.Before(keys.fetched.Add(ciOIDCKeyTTL))
}

func ciWorkflowFetchKeySnapshot(ctx context.Context, fetch func(context.Context) (*ciOIDCKeys, error)) (*ciOIDCKeys, error) {
	ctx, cancel := context.WithTimeout(ctx, ciWorkflowRefreshTimeout)
	defer cancel()
	keys, err := fetch(ctx)
	if ctx.Err() != nil || err != nil || !ciWorkflowKeySnapshotCurrent(keys, time.Now()) {
		return nil, ErrObservation
	}
	return keys, nil
}

func (r *ciWorkflowRuntime) refresh(fetch func(context.Context) (*ciOIDCKeys, error), interval time.Duration) {
	defer close(r.refreshDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.life.Done():
			return
		case <-ticker.C:
			keys, err := ciWorkflowFetchKeySnapshot(r.life, fetch)
			r.mu.Lock()
			if !r.closing && r.life.Err() == nil {
				if err == nil {
					r.keys.Store(keys)
				} else if !ciWorkflowKeySnapshotCurrent(r.keys.Load(), time.Now()) {
					r.keys.Store(nil)
				}
			}
			r.mu.Unlock()
		}
	}
}

func (r *ciWorkflowRuntime) requestStop() {
	if r == nil {
		return
	}
	r.stop.Do(func() {
		r.mu.Lock()
		r.closing = true // stop new handlers before waiting for any committing writer
		r.mu.Unlock()
		go func() {
			r.enrollment.revoke() // serialize against the guarded writer's final commit
			r.keys.Store(nil)
			r.cancel()
			_ = r.server.Close()
			<-r.refreshDone
			r.active.Wait()
			r.files.Close()
			r.actions.Close()
			if r.store.close() != nil {
				r.stopErr = ErrObservation
			}
			close(r.done)
		}()
	})
}

// close initiates shutdown even when the caller's wait expires. There is
// never a second lifecycle or enrollment reactivation on this handle.
func (r *ciWorkflowRuntime) close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.requestStop()
	if ctx == nil {
		return ErrObservation
	}
	select {
	case <-r.done:
		return r.stopErr
	case <-ctx.Done():
		return ErrObservation
	}
}
