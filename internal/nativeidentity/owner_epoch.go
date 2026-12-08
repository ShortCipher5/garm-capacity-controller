package nativeidentity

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
)

const (
	OwnerEpochHeader          = "X-Garm-Native-Owner-Epoch"
	OwnerEpochScopeHeader     = "X-Garm-Native-Owner-Scope"
	OwnerEpochChallengeHeader = "X-Garm-Native-Owner-Challenge"
	OwnerEpochPath            = "/v1/native/owner-epoch"
	OwnerEpochVersion         = "garm-native-owner-epoch/v1"
)

// OwnerEpochRecord is minted live by the single in-memory execution owner in
// response to a one-shot controller challenge. Unlike static TLS role leaves or
// domain birth files, Incarnation is seeded from CSPRNG once at fresh owner
// process birth after claiming the private native client and cannot be
// reproduced by a restarted, replaced or restored backup owner process.
type OwnerEpochRecord struct {
	Version             string `json:"version"`
	DomainID            string `json:"domain_id"`
	PolicyDigest        string `json:"policy_digest"`
	OwnerClientLeaf     string `json:"owner_client_leaf"`
	OwnerServerLeaf     string `json:"owner_server_leaf"`
	ScopeSHA256         string `json:"scope_sha256"`
	Incarnation         string `json:"incarnation"`
	Challenge           string `json:"challenge"`
	NativeServerKey     string `json:"native_server_key"`
	NativeOrigin        string `json:"native_origin"`
	NativeScope         string `json:"native_scope"`
	NativeServerName    string `json:"native_server_name"`
	NativeServerVersion string `json:"native_server_version"`
}

func (r OwnerEpochRecord) Valid() bool {
	zero := strings.Repeat("0", 64)
	for _, h := range []string{
		r.DomainID, r.PolicyDigest, r.OwnerClientLeaf, r.OwnerServerLeaf,
		r.ScopeSHA256, r.Incarnation, r.Challenge, r.NativeServerKey, r.NativeOrigin, r.NativeScope,
	} {
		if !validHash(h) || h == zero {
			return false
		}
	}
	return r.Version == OwnerEpochVersion &&
		r.OwnerClientLeaf != r.OwnerServerLeaf &&
		validName(r.NativeServerName) &&
		(r.NativeServerVersion == "6.0.4" || r.NativeServerVersion == DirIncusVersion) &&
		r.NativeOrigin == Fingerprint([]byte("garm-owned-domain/v1\x00"+r.DomainID)) &&
		r.NativeScope == Fingerprint([]byte("garm-owned-domain/v1\x00"+r.DomainID+"\x00default"))
}

type OwnerEpochObservation struct {
	record OwnerEpochRecord
	at     time.Time
	valid  bool
}

func (o OwnerEpochObservation) Valid() bool { return o.valid && !o.at.IsZero() && o.record.Valid() }
func (o OwnerEpochObservation) Record() OwnerEpochRecord {
	if !o.Valid() {
		return OwnerEpochRecord{}
	}
	return o.record
}
func (o OwnerEpochObservation) ObservedAt() time.Time {
	if !o.Valid() {
		return time.Time{}
	}
	return o.at
}

func validPinnedEpochConfig(c Configuration) bool {
	zero := strings.Repeat("0", 64)
	if c.ExpectedOwnerEpoch != "" && (!validHash(c.ExpectedOwnerEpoch) || c.ExpectedOwnerEpoch == zero) {
		return false
	}
	if c.ExpectedOwnerScope != "" && (!validHash(c.ExpectedOwnerScope) || c.ExpectedOwnerScope == zero) {
		return false
	}
	return true
}

func applyExpectedOwnerHeaders(req *http.Request, c Configuration) {
	if c.ExpectedOwnerEpoch != "" {
		req.Header.Set(OwnerEpochHeader, c.ExpectedOwnerEpoch)
	}
	if c.ExpectedOwnerScope != "" {
		req.Header.Set(OwnerEpochScopeHeader, c.ExpectedOwnerScope)
	}
}

func verifyExpectedOwnerHeaders(resp *http.Response, c Configuration) bool {
	if resp == nil {
		return false
	}
	if c.ExpectedOwnerEpoch != "" {
		vals := resp.Header.Values(OwnerEpochHeader)
		if len(vals) != 1 || vals[0] != c.ExpectedOwnerEpoch {
			return false
		}
	}
	if c.ExpectedOwnerScope != "" {
		vals := resp.Header.Values(OwnerEpochScopeHeader)
		if len(vals) != 1 || vals[0] != c.ExpectedOwnerScope {
			return false
		}
	}
	return true
}

// ObserveOwnerEpoch performs a fresh challenge-bound mTLS 1.3 exchange with the
// enrolled owner to verify its live process epoch and underlying Incus domain
// identity. When Configuration pins ExpectedOwnerEpoch or ExpectedOwnerScope,
// any mismatch fails closed.
func ObserveOwnerEpoch(ctx context.Context, c Configuration) (OwnerEpochObservation, error) {
	version := c.nativeServerVersion()
	if ctx == nil || ctx.Err() != nil || version == "" || c.TLS == nil || c.TLS.InsecureSkipVerify || c.TLS.RootCAs == nil ||
		c.TLS.GetClientCertificate != nil || len(c.TLS.Certificates) != 1 || len(c.TLS.Certificates[0].Certificate) == 0 ||
		!validHash(c.OwnerServerLeaf) || !validHash(c.OwnerClientLeaf) || !validHash(c.PolicyDigest) || !validHash(c.DomainID) ||
		c.OwnerServerLeaf == c.OwnerClientLeaf || !validPinnedEpochConfig(c) {
		return OwnerEpochObservation{}, ErrObservation
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return OwnerEpochObservation{}, ErrObservation
	}
	clientCert, err := x509.ParseCertificate(c.TLS.Certificates[0].Certificate[0])
	if err != nil || len(clientCert.RawSubjectPublicKeyInfo) == 0 {
		return OwnerEpochObservation{}, ErrObservation
	}
	if clientLeaf := Fingerprint(clientCert.Raw); clientLeaf == c.OwnerServerLeaf || clientLeaf == c.OwnerClientLeaf {
		return OwnerEpochObservation{}, ErrObservation
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil || nonceBytes == ([32]byte{}) {
		return OwnerEpochObservation{}, ErrObservation
	}
	challenge := hex.EncodeToString(nonceBytes[:])

	began := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	tlsConfig := c.TLS.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.SessionTicketsDisabled = true
	tlsConfig.ClientSessionCache = nil
	tlsConfig.KeyLogWriter = nil
	previous := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version < tls.VersionTLS13 || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
			Fingerprint(state.PeerCertificates[0].Raw) != c.OwnerServerLeaf ||
			bytes.Equal(clientCert.RawSubjectPublicKeyInfo, state.PeerCertificates[0].RawSubjectPublicKeyInfo) {
			return ErrObservation
		}
		if previous != nil {
			return previous(state)
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:        tlsConfig,
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 8192,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrObservation }}

	u.Path = OwnerEpochPath
	request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return OwnerEpochObservation{}, ErrObservation
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set(OwnerEpochChallengeHeader, challenge)
	applyExpectedOwnerHeaders(request, c)

	response, err := client.Do(request)
	if err != nil {
		return OwnerEpochObservation{}, ErrObservation
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || !verifyExpectedOwnerHeaders(response, c) {
		return OwnerEpochObservation{}, ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(raw) > 8192 {
		return OwnerEpochObservation{}, ErrObservation
	}
	var got OwnerEpochRecord
	fields := []string{
		"version", "domain_id", "policy_digest", "owner_client_leaf", "owner_server_leaf",
		"scope_sha256", "incarnation", "challenge", "native_server_key",
		"native_origin", "native_scope", "native_server_name", "native_server_version",
	}
	if strictEvidence(raw, &got, fields) != nil || !got.Valid() {
		return OwnerEpochObservation{}, ErrObservation
	}
	canonical, err := json.Marshal(got)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return OwnerEpochObservation{}, ErrObservation
	}
	if got.Challenge != challenge || got.NativeServerVersion != version || got.DomainID != c.DomainID || got.PolicyDigest != c.PolicyDigest ||
		got.OwnerServerLeaf != c.OwnerServerLeaf || got.OwnerClientLeaf != c.OwnerClientLeaf ||
		(c.ExpectedOwnerEpoch != "" && got.Incarnation != c.ExpectedOwnerEpoch) ||
		(c.ExpectedOwnerScope != "" && got.ScopeSHA256 != c.ExpectedOwnerScope) ||
		reqCtx.Err() != nil || time.Since(began) > 5*time.Second {
		return OwnerEpochObservation{}, ErrObservation
	}
	if epochHeader := response.Header.Get(OwnerEpochHeader); epochHeader != "" && epochHeader != got.Incarnation {
		return OwnerEpochObservation{}, ErrObservation
	}
	if scopeHeader := response.Header.Get(OwnerEpochScopeHeader); scopeHeader != "" && scopeHeader != got.ScopeSHA256 {
		return OwnerEpochObservation{}, ErrObservation
	}
	return OwnerEpochObservation{record: got, at: began.UTC(), valid: true}, nil
}
