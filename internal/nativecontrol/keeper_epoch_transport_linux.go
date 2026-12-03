//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const keeperEpochVersion = "garm-private-keeper-epoch/v1"
const keeperEpochPath = "/v1/private/native/keeper-epoch"
const keeperEpochNonce = "X-Garm-Keeper-Epoch-Nonce"
const keeperEpochTimeout = 5 * time.Second
const maxKeeperEpochRequests = 4096

type keeperEpochRole struct {
	leaf, spki string
}

// keeperEpochEnrollment belongs to independently provisioned operator setup,
// never to an HTTP request. Controller DER must match existing owner role
// pins, not a key digest asserted by the new caller. The two keeper roles
// require separate credentials and reviewed trust.
type keeperEpochEnrollment struct {
	scope                                    ownerEpochScope
	incarnation                              string
	controllerClientDER, controllerServerDER []byte
	keeperListenerDER, keeperReaderDER       []byte
}

type keeperEpochPins struct {
	scope                  ownerEpochScope
	scopeHash, incarnation string
	listener, reader       keeperEpochRole
}

func keeperEpochRoleFromDER(der []byte) keeperEpochRole {
	if len(der) == 0 || len(der) > 16*1024 {
		return keeperEpochRole{}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return keeperEpochRole{}
	}
	return keeperEpochRole{nativeidentity.Fingerprint(cert.Raw), nativeidentity.Fingerprint(cert.RawSubjectPublicKeyInfo)}
}

func pinKeeperEpoch(e keeperEpochEnrollment) (keeperEpochPins, error) {
	zero := keeperEpochPins{}
	if !e.scope.valid() || !hash(e.incarnation) || e.incarnation == "0000000000000000000000000000000000000000000000000000000000000000" {
		return zero, ErrControl
	}
	cc, cs := keeperEpochRoleFromDER(e.controllerClientDER), keeperEpochRoleFromDER(e.controllerServerDER)
	listener, reader := keeperEpochRoleFromDER(e.keeperListenerDER), keeperEpochRoleFromDER(e.keeperReaderDER)
	if cc.leaf != e.scope.controllerClientLeaf || cs.leaf != e.scope.controllerServerLeaf {
		return zero, ErrControl
	}
	roles := [...]keeperEpochRole{{e.scope.serverLeaf, e.scope.serverSPKI}, {e.scope.claimLeaf, e.scope.claimSPKI}, cc, cs, listener, reader}
	scope := keeperEpochVersion + "\x00" + e.scope.domain + e.scope.policy
	for i, r := range roles {
		if !hash(r.leaf) || !hash(r.spki) {
			return zero, ErrControl
		}
		for _, prior := range roles[:i] {
			if prior.leaf == r.leaf || prior.spki == r.spki {
				return zero, ErrControl
			}
		}
		scope += r.leaf + r.spki // fixed-width canonical role order
	}
	return keeperEpochPins{e.scope, nativeidentity.Fingerprint([]byte(scope)), e.incarnation, listener, reader}, nil
}

func freezeKeeperEpochTLS(in *tls.Config, want keeperEpochRole) (*tls.Config, error) {
	if in == nil || in.InsecureSkipVerify || in.GetClientCertificate != nil || in.GetCertificate != nil ||
		in.GetConfigForClient != nil || in.VerifyConnection != nil || in.VerifyPeerCertificate != nil || in.KeyLogWriter != nil ||
		len(in.Certificates) != 1 || len(in.NameToCertificate) != 0 ||
		(in.MaxVersion != 0 && in.MaxVersion < tls.VersionTLS13) {
		return nil, ErrControl
	}
	cert := in.Certificates[0]
	if len(cert.Certificate) == 0 || len(cert.Certificate) > 8 || cert.PrivateKey == nil || keeperEpochRoleFromDER(cert.Certificate[0]) != want {
		return nil, ErrControl
	}
	chain := make([][]byte, len(cert.Certificate))
	for i, der := range cert.Certificate {
		if len(der) == 0 || len(der) > 16*1024 {
			return nil, ErrControl
		}
		chain[i] = bytes.Clone(der)
	}
	// Keep only reviewed local certificate bytes and trust. Do not inherit
	// dynamic selectors, callbacks, TLS sessions or unrelated policy.
	fixed := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		NextProtos:   []string{"http/1.1"},
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: cert.PrivateKey}},
	}
	if in.RootCAs != nil {
		fixed.RootCAs = in.RootCAs.Clone()
	}
	if in.ClientCAs != nil {
		fixed.ClientCAs = in.ClientCAs.Clone()
	}
	return fixed, nil
}

func keeperEpochPeer(st tls.ConnectionState, want keeperEpochRole) bool {
	return verifiedLeaf(&st, want.leaf) && keeperEpochRoleFromDER(st.PeerCertificates[0].Raw) == want
}

func keeperEpochListenerTLS(cfg *tls.Config, pins keeperEpochPins) (*tls.Config, error) {
	fixed, err := freezeKeeperEpochTLS(cfg, pins.listener)
	if err != nil || fixed.ClientCAs == nil {
		return nil, ErrControl
	}
	fixed.ClientAuth = tls.RequireAndVerifyClientCert
	fixed.VerifyConnection = func(st tls.ConnectionState) error {
		if !keeperEpochPeer(st, pins.reader) {
			return ErrControl
		}
		return nil
	}
	return fixed, nil
}

type keeperEpochReply struct {
	Version     string `json:"version"`
	ScopeSHA256 string `json:"scope_sha256"`
	Incarnation string `json:"incarnation"`
	Nonce       string `json:"nonce"`
}

type keeperEpochHandler struct {
	owner *executionOwner
	pins  keeperEpochPins
	mu    sync.Mutex
	seen  map[[32]byte]struct{}
}

// newKeeperEpochObserver is opt-in and unmounted. It creates no listener,
// publishes no route to the default owner, and grants no operation authority.
func newKeeperEpochObserver(owner *executionOwner, enrollment keeperEpochEnrollment, credentials *tls.Config) (*http.Server, error) {
	pins, err := pinKeeperEpoch(enrollment)
	if err != nil || owner == nil || owner.epoch.scope != pins.scope || owner.epoch.incarnation != pins.incarnation ||
		!owner.holdsOwnerEpochScope(pins.scope) {
		return nil, ErrControl
	}
	auth, err := keeperEpochListenerTLS(credentials, pins)
	if err != nil {
		return nil, err
	}
	h := &keeperEpochHandler{owner: owner, pins: pins, seen: make(map[[32]byte]struct{})}
	return &http.Server{
		Handler: h, TLSConfig: auth, ReadHeaderTimeout: keeperEpochTimeout, ReadTimeout: keeperEpochTimeout,
		WriteTimeout: keeperEpochTimeout, IdleTimeout: keeperEpochTimeout, MaxHeaderBytes: 4096,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}, nil
}

func decodeKeeperEpochNonce(text string) ([32]byte, bool) {
	var out [32]byte
	if !hash(text) {
		return out, false
	}
	if _, err := hex.Decode(out[:], []byte(text)); err != nil || out == ([32]byte{}) {
		return [32]byte{}, false
	}
	return out, true
}

func (h *keeperEpochHandler) takeNonce(challenge [32]byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil || len(h.seen) >= maxKeeperEpochRequests {
		return false
	}
	if _, replay := h.seen[challenge]; replay {
		return false
	}
	// No eviction or retry for the same nonce during this listener lifetime.
	// The dedicated reader independently generates a fresh nonce per attempt.
	h.seen[challenge] = struct{}{}
	return true
}

type keeperEpochReadWindow struct {
	elapsedCutoff     time.Time
	inheritedDeadline time.Time
	hasInherited      bool
}

func keeperEpochWindow(parent context.Context, began time.Time) keeperEpochReadWindow {
	deadline, hasDeadline := parent.Deadline()
	window := keeperEpochTimeout
	if hasDeadline {
		if remaining := deadline.Sub(began); remaining < window {
			window = remaining
		}
	}
	// Keep the original deadline independently: WithDeadline can replace
	// a wall-only deadline with the local monotonic projection.
	return keeperEpochReadWindow{
		elapsedCutoff: began.Add(window), inheritedDeadline: deadline, hasInherited: hasDeadline,
	}
}

func (w keeperEpochReadWindow) active(ctx context.Context, now time.Time) bool {
	return ctx.Err() == nil && now.Before(w.elapsedCutoff) &&
		(!w.hasInherited || now.Before(w.inheritedDeadline))
}

func keeperEpochBudget(parent context.Context) (context.Context, context.CancelFunc, func() bool) {
	window := keeperEpochWindow(parent, time.Now())
	ctx, cancel := context.WithDeadline(parent, window.elapsedCutoff)
	return ctx, cancel, func() bool { return window.active(ctx, time.Now()) }
}

func (h *keeperEpochHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || !r.TLS.HandshakeComplete || !keeperEpochPeer(*r.TLS, h.pins.reader) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	values := r.Header.Values(keeperEpochNonce)
	if r.Method != http.MethodGet || r.URL.Path != keeperEpochPath || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.URL.IsAbs() || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(values) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel, alive := keeperEpochBudget(r.Context())
	defer cancel()
	nonce, ok := decodeKeeperEpochNonce(values[0])
	if !ok || !alive() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !h.takeNonce(nonce) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	snapshot, err := h.owner.snapshotOwnerEpoch(ctx, h.pins.scope, h.pins.incarnation, nonce)
	if err != nil || !alive() || snapshot.observedAt.IsZero() || snapshot.challenge != nonce ||
		!snapshot.epoch.matches(h.pins.scope, h.pins.incarnation, nonce) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := json.Marshal(keeperEpochReply{keeperEpochVersion, h.pins.scopeHash, h.pins.incarnation, values[0]})
	if err != nil || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

type keeperEpochReader struct {
	client   *http.Client
	endpoint string
	pins     keeperEpochPins
}

func newKeeperEpochReader(endpoint string, enrollment keeperEpochEnrollment, credentials *tls.Config) (*keeperEpochReader, error) {
	pins, err := pinKeeperEpoch(enrollment)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || endpoint != "https://"+u.Host {
		return nil, ErrControl
	}
	host, port, err := net.SplitHostPort(u.Host)
	address, addrErr := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || addrErr != nil || address.Zone() != "" || (!address.IsLoopback() && !address.IsPrivate()) ||
		portErr != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return nil, ErrControl
	}
	fixed, err := freezeKeeperEpochTLS(credentials, pins.reader)
	if err != nil || fixed.RootCAs == nil {
		return nil, ErrControl
	}
	fixed.ServerName = host
	fixed.VerifyConnection = func(st tls.ConnectionState) error {
		if !keeperEpochPeer(st, pins.listener) {
			return ErrControl
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig: fixed, DisableKeepAlives: true, DisableCompression: true,
		DialContext: (&net.Dialer{Timeout: keeperEpochTimeout}).DialContext, TLSHandshakeTimeout: keeperEpochTimeout,
		ResponseHeaderTimeout: keeperEpochTimeout, MaxResponseHeaderBytes: 4096,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &keeperEpochReader{client, endpoint + keeperEpochPath, pins}, nil
}

// observe authenticates a fresh response, not independent custody, rollback
// exclusion, an owner restart decision, or permission to mutate.
func (r *keeperEpochReader) observe(parent context.Context) (keeperEpochReply, error) {
	if r == nil || r.client == nil || parent == nil {
		return keeperEpochReply{}, ErrControl
	}
	ctx, cancel, alive := keeperEpochBudget(parent)
	defer cancel()
	var nonceBytes [32]byte
	if !alive() {
		return keeperEpochReply{}, ErrControl
	}
	if _, err := rand.Read(nonceBytes[:]); err != nil || nonceBytes == ([32]byte{}) {
		return keeperEpochReply{}, ErrControl
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.endpoint, nil)
	if err != nil || !alive() {
		return keeperEpochReply{}, ErrControl
	}
	req.Header.Set(keeperEpochNonce, nonce)
	resp, err := r.client.Do(req)
	if err != nil {
		return keeperEpochReply{}, ErrControl
	}
	defer resp.Body.Close()
	contentTypes := resp.Header.Values("Content-Type")
	if !alive() || resp.StatusCode != http.StatusOK || resp.TLS == nil || !resp.TLS.HandshakeComplete ||
		!keeperEpochPeer(*resp.TLS, r.pins.listener) || len(contentTypes) != 1 || contentTypes[0] != "application/json" ||
		resp.ContentLength > 2048 {
		return keeperEpochReply{}, ErrControl
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2049))
	var got keeperEpochReply
	if err != nil || len(raw) > 2048 || json.Unmarshal(raw, &got) != nil {
		return keeperEpochReply{}, ErrControl
	}
	canonical, err := json.Marshal(got)
	if err != nil || !bytes.Equal(canonical, raw) ||
		got != (keeperEpochReply{keeperEpochVersion, r.pins.scopeHash, r.pins.incarnation, nonce}) || !alive() {
		return keeperEpochReply{}, ErrControl
	}
	return got, nil
}
