//go:build linux

package dirintake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
)

// MediationCA holds the narrowly scoped, Name-Constrained per-runner CA used
// ONLY to terminate TLS inside HTTP CONNECT tunnels for pinned GitHub Actions
// runner control-plane hosts. It is never installed into system TLS stores and
// refuses to mint certificates for non-control-plane hosts or IP addresses.
type MediationCA struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
	sha256  string

	mu    sync.Mutex
	cache map[string]cachedLeaf
}

type cachedLeaf struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// GenerateMediationCA mints a fresh per-runner ECDSA P-256 CA certificate with
// critical X.509 Name Constraints restricted strictly to actions.githubusercontent.com
// (and leaf-only MaxPathLenZero).
func GenerateMediationCA(runnerName string, lifetime time.Duration) (certPEM, keyPEM []byte, sha256Hex string, err error) {
	if runnerName == "" || lifetime <= 0 || lifetime > 24*time.Hour {
		return nil, nil, "", ErrIntakeConflict
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "garm-dir-control-plane-ca-" + runnerName},
		NotBefore:                   now.Add(-time.Minute),
		NotAfter:                    now.Add(lifetime),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"actions.githubusercontent.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, "", err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, "", err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	sum := sha256.Sum256(certPEM)
	return certPEM, keyPEM, hex.EncodeToString(sum[:]), nil
}

// LoadMediationCA validates and loads a per-runner Name-Constrained mediation CA
// from cert and private key PEM bytes, requiring exact SHA-256 match if expectedSHA
// is non-empty.
func LoadMediationCA(certPEM, keyPEM []byte, expectedSHA string) (*MediationCA, error) {
	if err := protectedinit.VerifyScopedControlPlaneCAPEM(certPEM, time.Now().UTC()); err != nil {
		return nil, ErrIntakeConflict
	}
	sum := sha256.Sum256(certPEM)
	shaHex := hex.EncodeToString(sum[:])
	if expectedSHA != "" && shaHex != expectedSHA {
		return nil, ErrIntakeConflict
	}
	cBlock, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, ErrIntakeConflict
	}
	kBlock, kRest := pem.Decode(keyPEM)
	if kBlock == nil || len(strings.TrimSpace(string(kRest))) != 0 {
		return nil, ErrIntakeConflict
	}
	var ecKey *ecdsa.PrivateKey
	switch kBlock.Type {
	case "EC PRIVATE KEY":
		ecKey, err = x509.ParseECPrivateKey(kBlock.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(kBlock.Bytes)
		if err == nil {
			var ok bool
			ecKey, ok = parsed.(*ecdsa.PrivateKey)
			if !ok {
				err = errors.New("non-ECDSA key")
			}
		}
	default:
		return nil, ErrIntakeConflict
	}
	if err != nil || ecKey == nil {
		return nil, ErrIntakeConflict
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&ecKey.PublicKey) {
		return nil, ErrIntakeConflict
	}
	return &MediationCA{
		cert:    cert,
		certPEM: append([]byte(nil), certPEM...),
		key:     ecKey,
		sha256:  shaHex,
		cache:   make(map[string]cachedLeaf),
	}, nil
}

// SHA256 returns the lowercase hex SHA-256 digest of the CA PEM bytes.
func (ca *MediationCA) SHA256() string {
	if ca == nil {
		return ""
	}
	return ca.sha256
}

// CertPEM returns a defensive copy of the CA certificate PEM.
func (ca *MediationCA) CertPEM() []byte {
	if ca == nil {
		return nil
	}
	return append([]byte(nil), ca.certPEM...)
}

// MintLeaf returns a short-lived leaf TLS certificate for a single pinned
// GitHub Actions control-plane DNS host. Non-control-plane hosts, wildcards,
// and IP addresses are strictly refused.
func (ca *MediationCA) MintLeaf(host string) (*tls.Certificate, error) {
	if ca == nil {
		return nil, ErrIntakeConflict
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.HasPrefix(h, "*.") || net.ParseIP(h) != nil || !protectedboot.AllowedControlPlaneHost(h) {
		return nil, ErrIntakeConflict
	}
	now := time.Now().UTC()
	ca.mu.Lock()
	if c, ok := ca.cache[h]; ok && now.Add(time.Minute).Before(c.expiresAt) {
		ca.mu.Unlock()
		return c.cert, nil
	}
	ca.mu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	exp := now.Add(15 * time.Minute)
	if exp.After(ca.cert.NotAfter) {
		exp = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: h},
		DNSNames:     []string{h},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	ca.mu.Lock()
	ca.cache[h] = cachedLeaf{cert: tlsCert, expiresAt: exp}
	ca.mu.Unlock()
	return tlsCert, nil
}
