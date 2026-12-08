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
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const retirementArmedPath = "/v1/native/retirement-armed"
const retirementArmedBudget = 5 * time.Second
const retirementArmedMax = 4096

// RetirementArmedExpectation contains independently configured public pins, not
// data learned from the owner being verified.
type RetirementArmedExpectation struct {
	Binding             writeranchor.Binding `json:"binding"`
	OwnerSPKISHA256     string               `json:"owner_spki_sha256"`
	CustodianSPKISHA256 string               `json:"custodian_spki_sha256"`
	CustodianEndpoint   string               `json:"custodian_endpoint"`
}

type retirementArmedRecord struct {
	Version      string                     `json:"version"`
	DomainID     string                     `json:"domain_id"`
	PolicyDigest string                     `json:"policy_digest"`
	Generation   string                     `json:"generation"`
	Scope        string                     `json:"scope"`
	Nonce        string                     `json:"nonce"`
	Expectation  RetirementArmedExpectation `json:"expectation"`
}

func retirementArmedPin(s string) bool {
	return hash(s) && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
}

func retirementArmedEndpoint(endpoint string) (*url.URL, bool) {
	u, err := url.Parse(endpoint)
	return u, err == nil && len(endpoint) <= 512 && u.Scheme == "https" &&
		u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") &&
		u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

func (e RetirementArmedExpectation) valid(scope string) bool {
	_, endpointOK := retirementArmedEndpoint(e.CustodianEndpoint)
	return endpointOK && e.Binding.Scope == scope && retirementArmedPin(scope) &&
		retirementArmedPin(e.Binding.Authority) && retirementArmedPin(e.Binding.Lineage) &&
		e.Binding.Authority != scope && e.Binding.Lineage != scope && e.Binding.Lineage != e.Binding.Authority &&
		retirementArmedPin(e.OwnerSPKISHA256) && retirementArmedPin(e.CustodianSPKISHA256) && e.OwnerSPKISHA256 != e.CustodianSPKISHA256
}

// serveRetirementArmed is reached only after the controller mTLS peer and the
// current explicit owner epoch have been authenticated by the owner mux.
func (o *executionOwner) serveRetirementArmed(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != retirementArmedPath {
		return false
	}
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "exact retirement readiness GET required", http.StatusBadRequest)
		return true
	}
	challenges := r.Header.Values(nativeidentity.OwnerEpochChallengeHeader)
	if len(challenges) != 1 || !retirementArmedPin(challenges[0]) {
		http.Error(w, "single retirement readiness challenge required", http.StatusBadRequest)
		return true
	}
	if o.retirementCustody == nil || !o.fenceState.requireExplicit {
		http.Error(w, "durable retirement owner unavailable", http.StatusServiceUnavailable)
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), retirementArmedBudget)
	defer cancel()
	scope := o.epoch.scope.scopeHash()
	record := retirementArmedRecord{Version: "native-retirement-armed/v1", DomainID: o.policy.DomainID(), PolicyDigest: o.policy.Digest(), Generation: o.epoch.incarnation, Scope: scope, Nonce: challenges[0]}
	err := o.withManagedSurface(ctx, func() error {
		if !o.retirementEnrolled(ctx) {
			return ErrControl
		}
		c := o.retirementCustody
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.held || c.client == nil {
			return ErrControl
		}
		enrollment, custodian, endpoint, ok := c.client.TransportPins()
		record.Expectation = RetirementArmedExpectation{Binding: enrollment.Binding, OwnerSPKISHA256: enrollment.OwnerSPKISHA256, CustodianSPKISHA256: custodian, CustodianEndpoint: endpoint}
		if !ok || enrollment.OwnerGeneration != record.Generation || !record.Expectation.valid(scope) ||
			c.client.VerifyRetainedCurrent(ctx, c.head) != nil {
			return ErrControl
		}
		return nil
	})
	if err != nil || ctx.Err() != nil || o.isFenced() {
		http.Error(w, "durable retirement owner unavailable", http.StatusServiceUnavailable)
		return true
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > retirementArmedMax {
		http.Error(w, "durable retirement owner unavailable", http.StatusServiceUnavailable)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
	return true
}

// VerifyRetirementArmed checks the exact enrolled owner's fresh, challenge-bound
// live custody proof over its existing mTLS role. It establishes neither
// operation acceptance nor authority to reclaim or release a runner.
func VerifyRetirementArmed(ctx context.Context, owner nativeidentity.Configuration, expected RetirementArmedExpectation) error {
	u, endpointOK := retirementArmedEndpoint(owner.Endpoint)
	if ctx == nil || ctx.Err() != nil || !endpointOK ||
		!expected.valid(owner.ExpectedOwnerScope) || !retirementArmedPin(owner.ExpectedOwnerEpoch) ||
		!retirementArmedPin(owner.DomainID) || !retirementArmedPin(owner.PolicyDigest) ||
		!retirementArmedPin(owner.OwnerClientLeaf) || !retirementArmedPin(owner.OwnerServerLeaf) ||
		owner.OwnerClientLeaf == owner.OwnerServerLeaf || owner.TLS == nil || owner.TLS.InsecureSkipVerify ||
		owner.TLS.RootCAs == nil || owner.TLS.GetClientCertificate != nil ||
		len(owner.TLS.Certificates) != 1 || len(owner.TLS.Certificates[0].Certificate) == 0 {
		return ErrControl
	}
	leaf, err := x509.ParseCertificate(owner.TLS.Certificates[0].Certificate[0])
	if err != nil || len(leaf.RawSubjectPublicKeyInfo) == 0 || nativeidentity.Fingerprint(leaf.Raw) == owner.OwnerClientLeaf ||
		nativeidentity.Fingerprint(leaf.Raw) == owner.OwnerServerLeaf {
		return ErrControl
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil || challenge == ([32]byte{}) {
		return ErrControl
	}
	nonce := hex.EncodeToString(challenge[:])
	ctx, cancel := context.WithTimeout(ctx, retirementArmedBudget)
	defer cancel()
	cfg := owner.TLS.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	cfg.ClientSessionCache = nil
	cfg.KeyLogWriter = nil
	prior := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
			nativeidentity.Fingerprint(s.PeerCertificates[0].Raw) != owner.OwnerServerLeaf ||
			bytes.Equal(s.PeerCertificates[0].RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return ErrControl
		}
		if prior != nil {
			return prior(s)
		}
		return nil
	}
	t := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		DialContext: (&net.Dialer{Timeout: retirementArmedBudget}).DialContext, TLSHandshakeTimeout: retirementArmedBudget, ResponseHeaderTimeout: retirementArmedBudget}
	defer t.CloseIdleConnections()
	client := &http.Client{Transport: t, Timeout: retirementArmedBudget, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrControl }}
	u.Path = retirementArmedPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ErrControl
	}
	req.Header.Set(nativeidentity.OwnerEpochHeader, owner.ExpectedOwnerEpoch)
	req.Header.Set(nativeidentity.OwnerEpochScopeHeader, owner.ExpectedOwnerScope)
	req.Header.Set(nativeidentity.OwnerEpochChallengeHeader, nonce)
	res, err := client.Do(req)
	if err != nil {
		return ErrControl
	}
	defer res.Body.Close()
	epochs, scopes := res.Header.Values(nativeidentity.OwnerEpochHeader), res.Header.Values(nativeidentity.OwnerEpochScopeHeader)
	if res.StatusCode != http.StatusOK || res.TLS == nil || !res.TLS.HandshakeComplete || res.Header.Get("Content-Type") != "application/json" ||
		len(epochs) != 1 || epochs[0] != owner.ExpectedOwnerEpoch || len(scopes) != 1 || scopes[0] != owner.ExpectedOwnerScope {
		return ErrControl
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, retirementArmedMax+1))
	want := retirementArmedRecord{Version: "native-retirement-armed/v1", DomainID: owner.DomainID, PolicyDigest: owner.PolicyDigest,
		Generation: owner.ExpectedOwnerEpoch, Scope: owner.ExpectedOwnerScope, Nonce: nonce, Expectation: expected}
	canonical, marshalErr := json.Marshal(want)
	if err != nil || marshalErr != nil || len(body) > retirementArmedMax || !bytes.Equal(body, canonical) || ctx.Err() != nil {
		return ErrControl
	}
	return nil
}
