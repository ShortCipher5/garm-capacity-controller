//go:build linux

package protectedinit

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

const maxMediationCABytes = 16384

// verifyMediationCA verifies the root-owned, narrowly scoped, Name-Constrained
// per-runner broker CA PEM inside the guest before launching Runner.Listener.
// Unconstrained CAs, writable files, symlinks, or digest mismatches are refused.
func verifyMediationCA(caPath string, expectedSHA string, now time.Time) error {
	f, err := rootFile(caPath, false)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ErrRefused
	}
	perm := st.Mode().Perm()
	if perm != 0444 && perm != 0644 {
		return ErrRefused
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxMediationCABytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxMediationCABytes {
		return ErrRefused
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expectedSHA {
		return ErrRefused
	}
	return VerifyScopedControlPlaneCAPEM(raw, now)
}

// VerifyScopedControlPlaneCAPEM validates that raw is a single PEM-encoded
// leaf-only CA certificate with critical X.509 Name Constraints restricted
// strictly to the GitHub Actions runner control-plane namespace.
func VerifyScopedControlPlaneCAPEM(raw []byte, now time.Time) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return ErrRefused
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ErrRefused
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || !cert.MaxPathLenZero || cert.MaxPathLen != 0 {
		return ErrRefused
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return ErrRefused
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 {
		return ErrRefused
	}
	if len(cert.PermittedIPRanges) != 0 || len(cert.PermittedURIDomains) != 0 {
		return ErrRefused
	}
	for _, dom := range cert.PermittedDNSDomains {
		d := strings.ToLower(strings.TrimSpace(dom))
		if d == "" {
			return ErrRefused
		}
		if d != "actions.githubusercontent.com" && !protectedboot.AllowedControlPlaneHost(d) {
			return ErrRefused
		}
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return ErrRefused
	}
	return nil
}

// buildRunnerEnv builds the clean child environment for stock Runner.Listener.
// When mediation is configured, it pins HTTPS_PROXY + SSL_CERT_FILE to the
// per-runner Name-Constrained broker CA and disables system CA directory
// fallback (SSL_CERT_DIR=/nonexistent) without modifying system TLS stores.
func buildRunnerEnv(root string, m *protectedboot.ControlPlaneMediation) ([]string, error) {
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + root,
		"LANG=C.UTF-8",
		"DOTNET_MULTILEVEL_LOOKUP=0",
	}
	if m == nil {
		return env, nil
	}
	if m.WorkflowLane == protectedboot.WorkflowLaneSharedCI {
		return nil, protectedboot.ErrCredentialIsolationRequired
	}
	if m.WorkflowLane != protectedboot.WorkflowLaneControlledTest {
		return nil, ErrRefused
	}
	env = append(env,
		"HTTPS_PROXY="+m.ProxyURL,
		"https_proxy="+m.ProxyURL,
		"NO_PROXY="+m.NoProxy,
		"no_proxy="+m.NoProxy,
		"SSL_CERT_FILE="+m.CAPath,
		"SSL_CERT_DIR=/nonexistent",
	)
	return env, nil
}
