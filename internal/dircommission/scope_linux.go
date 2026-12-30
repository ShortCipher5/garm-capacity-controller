//go:build linux

// Package dircommission authenticates a prospective host's first generation.
// Its observations authorize preallocation commissioning only. There is no
// native daemon, storage allocation, owner epoch observation or dispatch token.
package dircommission

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const Path = "/v1/first-generation-commission"

var ErrCommission = errors.New("first-generation host commissioning unavailable")

type Scope struct {
	BirthClientLeaf     string `json:"birth_client_leaf"`
	Controller          string `json:"controller"`
	Host                string `json:"host"`
	GroupID             string `json:"group_id"`
	RepositoryID        string `json:"repository_id"`
	RepositoryNumericID int64  `json:"repository_numeric_id"`
	PoolID              string `json:"pool_id"`
	DomainID            string `json:"domain_id"`
	PolicyDigest        string `json:"policy_digest"`
	OwnerIncarnation    string `json:"owner_incarnation"`
	OwnerScopeSHA256    string `json:"owner_scope_sha256"`
	NativeServerKey     string `json:"native_server_key"`
	OwnerClientLeaf     string `json:"owner_client_leaf"`
	OwnerServerLeaf     string `json:"owner_server_leaf"`
	RequestKey          string `json:"first_request_key"`
	HostIdentitySHA256  string `json:"host_identity_sha256"`
	OnboardingSHA256    string `json:"onboarding_sha256"`
}

func digest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
func uuid(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	flat := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(flat)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == flat && flat != strings.Repeat("0", 32)
}
func (s Scope) Valid() bool {
	for _, v := range []string{s.DomainID, s.PolicyDigest, s.OwnerIncarnation, s.OwnerScopeSHA256, s.NativeServerKey, s.OwnerClientLeaf, s.OwnerServerLeaf, s.RequestKey, s.HostIdentitySHA256, s.OnboardingSHA256, s.BirthClientLeaf} {
		if !digest(v) {
			return false
		}
	}
	for _, v := range []string{s.Host, s.Controller} {
		if v == "" || len(v) > 256 || strings.ContainsAny(v, "/\x00\r\n") {
			return false
		}
	}
	return s.BirthClientLeaf != s.OwnerServerLeaf && s.BirthClientLeaf != s.OwnerClientLeaf && s.OwnerServerLeaf != s.OwnerClientLeaf && uuid(s.GroupID) && uuid(s.RepositoryID) && uuid(s.PoolID) && s.RepositoryNumericID > 0
}

type Observation struct {
	scope        Scope
	bootID       string
	observedAt   time.Time
	serverSPKI   string
	observerLeaf string
}

func (o Observation) ObserverLeaf() string  { return o.observerLeaf }
func (o Observation) Scope() Scope          { return o.scope }
func (o Observation) BootID() string        { return o.bootID }
func (o Observation) ObservedAt() time.Time { return o.observedAt }
func (o Observation) ServerSPKI() string    { return o.serverSPKI }
func (o Observation) Valid() bool {
	return o.scope.Valid() && uuid(o.bootID) && !o.observedAt.IsZero() && digest(o.serverSPKI)
}

type statement struct {
	Scope      Scope  `json:"scope"`
	BootID     string `json:"boot_id"`
	Challenge  string `json:"challenge"`
	ClientLeaf string `json:"observer_leaf"`
	ServerKey  string `json:"commission_server_spki"`
}
type response struct {
	Statement   statement `json:"statement"`
	Certificate []byte    `json:"native_certificate_der"`
	Signature   []byte    `json:"signature"`
}

func signed(s statement) []byte {
	b, _ := json.Marshal(s)
	return append([]byte("garm-prospective-initial-generation/v1\x00"), b...)
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func decode(r io.Reader, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r, 16385))
	if err != nil || len(raw) == 0 || len(raw) > 16384 {
		return ErrCommission
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrCommission
	}
	return nil
}

func currentCertificate(cert *x509.Certificate) bool {
	now := time.Now()
	return cert != nil && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}
func publicAlgorithm(key crypto.PublicKey) x509.SignatureAlgorithm {
	switch key.(type) {
	case *rsa.PublicKey:
		return x509.SHA256WithRSA
	case *ecdsa.PublicKey:
		return x509.ECDSAWithSHA256
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

// Handler is a read-only, challenge-bound endpoint for one commissioning
// scope. The observer TLS role cannot call the Unix birth socket or promote
// the fence. inspect must verify current host and its original durable scope.
func Handler(scope Scope, observerLeaf, serverKey string, native tls.Certificate, inspect func(context.Context) (string, error)) (http.Handler, error) {
	if !scope.Valid() || !digest(observerLeaf) || !digest(serverKey) || observerLeaf == scope.BirthClientLeaf || observerLeaf == scope.OwnerClientLeaf || observerLeaf == scope.OwnerServerLeaf || serverKey == scope.NativeServerKey || inspect == nil || len(native.Certificate) != 1 {
		return nil, ErrCommission
	}
	cert, err := x509.ParseCertificate(native.Certificate[0])
	signer, ok := native.PrivateKey.(crypto.Signer)
	if err != nil || !ok || !currentCertificate(cert) || hash(cert.RawSubjectPublicKeyInfo) != scope.NativeServerKey || publicAlgorithm(cert.PublicKey) == x509.UnknownSignatureAlgorithm {
		return nil, ErrCommission
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != Path || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || hash(r.TLS.PeerCertificates[0].Raw) != observerLeaf {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var request struct {
			Challenge string `json:"challenge"`
		}
		if decode(r.Body, &request) != nil || !digest(request.Challenge) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		boot, err := inspect(r.Context())
		if err != nil || !uuid(boot) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		s := statement{scope, boot, request.Challenge, observerLeaf, serverKey}
		d := sha256.Sum256(signed(s))
		sig, err := signer.Sign(rand.Reader, d[:], crypto.SHA256)
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response{s, native.Certificate[0], sig})
	}), nil
}

// ValidateTransport checks the same static prerequisites as Observe without
// constructing a challenge or sending a request.
func (c ReaderConfig) ValidateTransport() error {
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return ErrCommission
	}
	_, _, _, err = readerTransport(c.Endpoint, c.ServerSPKI, trust, c.Scope)
	return err
}

func readerTransport(endpoint, serverSPKI string, trust *tls.Config, expected Scope) (*url.URL, string, *tls.Config, error) {
	u, err := url.Parse(endpoint)
	if !expected.Valid() || !digest(serverSPKI) || serverSPKI == expected.NativeServerKey || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || trust == nil || len(trust.Certificates) != 1 || len(trust.Certificates[0].Certificate) == 0 {
		return nil, "", nil, ErrCommission
	}
	peer := hash(trust.Certificates[0].Certificate[0])
	if peer == expected.BirthClientLeaf || peer == expected.OwnerClientLeaf || peer == expected.OwnerServerLeaf {
		return nil, "", nil, ErrCommission
	}
	pinned, err := securefiles.WithServerKeyPin(trust, serverSPKI)
	if err != nil {
		return nil, "", nil, err
	}
	pinned.MinVersion = tls.VersionTLS13
	pinned.MaxVersion = tls.VersionTLS13
	return u, peer, pinned, nil
}

func Observe(ctx context.Context, endpoint, serverSPKI string, trust *tls.Config, expected Scope) (Observation, error) {
	var zero Observation
	if ctx == nil || ctx.Err() != nil {
		return zero, ErrCommission
	}
	u, peer, pinned, err := readerTransport(endpoint, serverSPKI, trust, expected)
	if err != nil {
		return zero, err
	}
	tr := &http.Transport{TLSClientConfig: pinned, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	chal := make([]byte, 32)
	if _, err = rand.Read(chal); err != nil {
		return zero, err
	}
	challenge := hex.EncodeToString(chal)
	raw, _ := json.Marshal(map[string]string{"challenge": challenge})
	u.Path = Path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(raw))
	if err != nil {
		return zero, ErrCommission
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return zero, ErrCommission
	}
	defer resp.Body.Close()
	var out response
	if resp.StatusCode != http.StatusOK || decode(resp.Body, &out) != nil || out.Statement.Scope != expected || out.Statement.Challenge != challenge || out.Statement.ClientLeaf != peer || out.Statement.ServerKey != serverSPKI || !uuid(out.Statement.BootID) {
		return zero, ErrCommission
	}
	cert, err := x509.ParseCertificate(out.Certificate)
	if err != nil || !currentCertificate(cert) || hash(cert.RawSubjectPublicKeyInfo) != expected.NativeServerKey || publicAlgorithm(cert.PublicKey) == x509.UnknownSignatureAlgorithm || cert.CheckSignature(publicAlgorithm(cert.PublicKey), signed(out.Statement), out.Signature) != nil {
		return zero, ErrCommission
	}
	return Observation{expected, out.Statement.BootID, time.Now().UTC(), serverSPKI, peer}, nil
}

type ReaderConfig struct {
	Endpoint   string               `json:"endpoint"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TLS        securefiles.TLSFiles `json:"tls"`
	Scope      Scope                `json:"scope"`
}

func (c ReaderConfig) Observe(ctx context.Context) (Observation, error) {
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return Observation{}, err
	}
	return Observe(ctx, c.Endpoint, c.ServerSPKI, trust, c.Scope)
}
