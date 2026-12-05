package enrolledmonitoring

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
)

// PressureReviewerServerInput is reviewed deployment input for one exact
// reviewer role, server and enrolled host. The signer public key is separate
// from the TLS keys. This helper does not issue new authority or bind a listener.
type PressureReviewerServerInput struct {
	Role                   ReviewRole
	Monitoring             OptIn
	Address                string
	ServerSPKI, ClientSPKI string
	ServerCertificate      tls.Certificate
	ClientRootDER          [][]byte
	ReviewerPublicKey      ed25519.PublicKey
}

// PressureIssuerRequest is minted by the private admission handler after
// authenticated, bounded transport and exact cohort matching. It proves only
// request admission, not the underlying fresh evidence required to sign.
type PressureIssuerRequest struct {
	role      ReviewRole
	challenge Challenge
	clientPin string
}

func (r PressureIssuerRequest) Role() ReviewRole     { return r.role }
func (r PressureIssuerRequest) Challenge() Challenge { return r.challenge }
func (r PressureIssuerRequest) ClientSPKI() string   { return r.clientPin }

// PressureAttestationIssuer is independently deployed and qualified. It must
// verify its own current facts for the admitted request and refuse otherwise;
// the admission check, the peer, boot text and challenge are not proof. It must
// honor cancellation, perform no other role's work, and transfer a bounded
// signed reply exclusively. No issuer/private signing key is provided here.
type PressureAttestationIssuer func(context.Context, PressureIssuerRequest) ([]byte, error)

type pressureReviewerAdmission struct {
	life      context.Context
	role      ReviewRole
	path      string
	address   string
	scope     OptIn
	clientPin string
	signKey   ed25519.PublicKey
	issue     PressureAttestationIssuer
	busy      atomic.Bool
}

// NewPressureReviewerServer prepares an unstarted, private TLS 1.3 server.
// It creates no listener, public route, signer or host controls. The proposed
// listener must match the explicitly reviewed private address (checked again
// at admission). The caller owns the listener and shutdown. A misbehaving
// issuer retains the sole slot; cancellation cannot forcibly kill its code.
func NewPressureReviewerServer(life context.Context, in PressureReviewerServerInput, issue PressureAttestationIssuer) (*http.Server, error) {
	if life == nil || life.Err() != nil || issue == nil || !in.Monitoring.Enabled ||
		!validEnrollment(in.Monitoring.Enrollment) ||
		!validPressureObserver(in.Monitoring.Observer, in.Monitoring.Enrollment) {
		return nil, ErrUnavailable
	}
	address, err := netip.ParseAddrPort(in.Address)
	if err != nil || address.String() != in.Address || address.Port() == 0 || !privatePressureReviewerAddress(address.Addr()) {
		return nil, ErrUnavailable
	}
	var path string
	switch in.Role {
	case EnrollmentReviewer:
		path = PressureEnrollmentReviewPath
	case ObserverReviewer:
		path = PressureObserverReviewPath
	default:
		return nil, ErrUnavailable
	}
	signKey := ed25519.PublicKey(bytes.Clone(in.ReviewerPublicKey))
	if !ed25519key.ValidPublicKey(signKey) {
		return nil, ErrUnavailable
	}
	used := map[string]bool{}
	for _, pin := range []string{
		in.ClientSPKI, in.ServerSPKI, reviewerSPKI(signKey),
		in.Monitoring.Enrollment.DaemonSPKISHA256, in.Monitoring.Enrollment.IncusClientSPKISHA256,
		in.Monitoring.Observer.ServerSPKISHA256, in.Monitoring.Observer.ClientSPKISHA256,
	} {
		if !digest(pin) || used[pin] {
			return nil, ErrUnavailable
		}
		used[pin] = true
	}
	roots := pressureReviewerRoots(in.ClientRootDER)
	cert, ok := pressureReviewerServerCertificate(in.ServerCertificate, in.ServerSPKI)
	if roots == nil || !ok {
		return nil, ErrUnavailable
	}
	admission := &pressureReviewerAdmission{life: life, role: in.Role, path: path, address: in.Address,
		scope: in.Monitoring, clientPin: in.ClientSPKI, signKey: signKey, issue: issue}
	trust := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if life.Err() != nil || !pressureReviewerClientVerified(&cs, admission.clientPin) {
				return ErrUnavailable
			}
			return nil
		},
	}
	s := &http.Server{
		Addr: in.Address, Handler: admission, TLSConfig: trust,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		BaseContext:       func(net.Listener) context.Context { return life },
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: pressureReviewAttemptBudget,
		WriteTimeout: pressureReviewAttemptBudget, IdleTimeout: time.Second, MaxHeaderBytes: 4096,
	}
	s.SetKeepAlivesEnabled(false)
	return s, nil
}

func pressureReviewerServerCertificate(in tls.Certificate, pin string) (tls.Certificate, bool) {
	var cert tls.Certificate
	if len(in.Certificate) < 1 || len(in.Certificate) > 8 {
		return tls.Certificate{}, false
	}
	for _, raw := range in.Certificate {
		if len(raw) == 0 || len(raw) > 16<<10 {
			return tls.Certificate{}, false
		}
		cert.Certificate = append(cert.Certificate, bytes.Clone(raw))
	}
	key, ok := in.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return tls.Certificate{}, false
	}
	key = ed25519.PrivateKey(bytes.Clone(key))
	if !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.IsCA {
		return tls.Certificate{}, false
	}
	actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if pin != hex.EncodeToString(actual[:]) || reviewerSPKI(key.Public()) != pin {
		return tls.Certificate{}, false
	}
	cert.Leaf, cert.PrivateKey = leaf, key
	return cert, true
}

func pressureReviewerClientVerified(state *tls.ConnectionState, pin string) bool {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil {
		return false
	}
	actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(actual[:]) != pin {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && bytes.Equal(chain[0].Raw, leaf.Raw) {
			return true
		}
	}
	return false
}

// This protocol does not accept proxy-derived identity, arbitrary metadata or
// alternative request shape. Only the headers emitted by #768's direct
// HTTP/1.1 client are recognized.
func pressureReviewerRequestShape(r *http.Request, address, path string) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || local == nil || local.String() != address || r.Host != address ||
		r.Method != http.MethodPost || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.URL == nil ||
		r.URL.Path != path || r.RequestURI != path || r.ContentLength < 1 || r.ContentLength > MaxPressureReviewRequestBytes ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Body == nil {
		return false
	}
	for key, value := range r.Header {
		if len(value) != 1 {
			return false
		}
		switch key {
		case "Accept", "Content-Type":
			if value[0] != "application/json" {
				return false
			}
		case "Content-Length":
			if value[0] != strconv.FormatInt(r.ContentLength, 10) {
				return false
			}
		case "Connection":
			if value[0] != "close" {
				return false
			}
		case "User-Agent":
			if len(value[0]) > 128 {
				return false
			}
		default:
			return false
		}
	}
	return r.Header.Get("Content-Type") == "application/json" && r.Header.Get("Accept") == "application/json"
}

func (h *pressureReviewerAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	controller := http.NewResponseController(w)
	refuse := func(code int) {
		w.Header().Set("Connection", "close")
		// Do not let the server try to read a rejected, potentially
		// unbounded body while retiring the connection.
		_ = controller.SetReadDeadline(time.Now())
		w.WriteHeader(code)
	}
	if h.life.Err() != nil || r.Context().Err() != nil || !pressureReviewerClientVerified(r.TLS, h.clientPin) {
		refuse(http.StatusUnauthorized)
		return
	}
	if !pressureReviewerRequestShape(r, h.address, h.path) {
		refuse(http.StatusBadRequest)
		return
	}
	if !h.busy.CompareAndSwap(false, true) {
		refuse(http.StatusServiceUnavailable)
		return
	}
	defer h.busy.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), pressureReviewAttemptBudget)
	defer cancel()
	bound, _ := ctx.Deadline()
	if controller.SetReadDeadline(bound) != nil || controller.SetWriteDeadline(bound) != nil {
		refuse(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxPressureReviewRequestBytes+1))
	if err != nil || int64(len(raw)) != r.ContentLength || len(raw) > MaxPressureReviewRequestBytes || ctx.Err() != nil {
		refuse(http.StatusBadRequest)
		return
	}
	challenge, err := DecodePressureReviewRequest(raw, h.role)
	now := time.Now()
	if err != nil || challenge.Enrollment != h.scope.Enrollment || challenge.Observer != h.scope.Observer ||
		now.UTC().Before(challenge.Issued) || !now.UTC().Before(challenge.Expires) || h.life.Err() != nil {
		refuse(http.StatusBadRequest)
		return
	}
	// Rebase the request's wall expiry on a local monotonic sample. It may
	// shorten, never extend, either the parent deadline or the local budget.
	until := minTime(bound, now.Add(challenge.Expires.Sub(now.UTC())))
	readCtx, stop := context.WithDeadline(ctx, until)
	defer stop()
	if controller.SetWriteDeadline(until) != nil || readCtx.Err() != nil {
		refuse(http.StatusServiceUnavailable)
		return
	}
	rawReply, err := h.issue(readCtx, PressureIssuerRequest{h.role, challenge, h.clientPin})
	if err != nil || readCtx.Err() != nil || h.life.Err() != nil || len(rawReply) == 0 || len(rawReply) > MaxPressureReviewReplyBytes {
		refuse(http.StatusServiceUnavailable)
		return
	}
	// Response shape and independent signature are checked before any bytes
	// leave. Never sign, repair, infer, or transform the issuer's assertion.
	reply := bytes.Clone(rawReply)
	att, ok := decodePressureReviewReply(reply, h.role, hex.EncodeToString(challenge.Nonce[:]))
	msg, attErr := PressureAttestationMessage(h.role, challenge, att.Observed)
	finished := time.Now()
	if !ok || attErr != nil || att.Observed.After(finished.UTC()) || !ed25519.Verify(h.signKey, msg, att.Signature) ||
		readCtx.Err() != nil || h.life.Err() != nil || !finished.Before(until) || !finished.UTC().Before(challenge.Expires) {
		refuse(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
	_, _ = w.Write(reply)
}
