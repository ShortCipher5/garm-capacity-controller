//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// Physical observer only, on the original ingress parent after the separately
// authorized listener starts. Never opens a webhook HTTP request. These
// digests are covered by the original reviewer's signed portable observation.
type publicWebhookObservation struct {
	BundleSHA256   string
	RootSHA256     string
	PeerDER_SHA256 []string
}

// System CA data is public, unlike the earlier strict owner-only private
// recipes. Both roots and trust store must be canonical root-owned read-only
// to non-root, regular files under actual root-owned system directories.
// A signed plan path is not permission to read arbitrary files.
func readPhysicalSystemCA(path string, limit int64) ([]byte, error) {
	if limit <= 0 || (path != "/etc/ssl/certs/ca-certificates.crt" && !strings.HasPrefix(path, "/usr/share/ca-certificates/")) ||
		!strings.HasSuffix(path, ".crt") || ValidateSupervisorFilePath(path) != nil {
		return nil, ErrBoundary
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrBoundary
	}
	f := os.NewFile(uintptr(fd), "physical-system-ca")
	defer f.Close()
	var before, after syscall.Stat_t
	if e = syscall.Fstat(fd, &before); e != nil || before.Uid != 0 || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&07777 != 0644 && before.Mode&07777 != 0444 || before.Size <= 0 || before.Size > limit {
		return nil, ErrBoundary
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) != before.Size || syscall.Fstat(fd, &after) != nil ||
		before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mode != after.Mode || before.Ctim != after.Ctim || before.Mtim != after.Mtim {
		return nil, ErrBoundary
	}
	current, e := os.Lstat(path)
	if e != nil || !current.Mode().IsRegular() {
		return nil, ErrBoundary
	}
	s, ok := current.Sys().(*syscall.Stat_t)
	if !ok || s.Dev != before.Dev || s.Ino != before.Ino || s.Ctim != before.Ctim || s.Mtim != before.Mtim {
		return nil, ErrBoundary
	}
	return raw, nil
}

func publicObservationExpected(p admission.DIRRenewalPlan, now time.Time) (*publicWebhookObservation, string, []byte, [][]byte, error) {
	if p.PostTerminalPublicWebhookChain == nil {
		return nil, "", nil, nil, nil
	}
	host, root, chain, e := p.PublicWebhookTLSMaterial(now)
	if e != nil {
		return nil, "", nil, nil, ErrBoundary
	}
	result := &publicWebhookObservation{BundleSHA256: hashBytes(p.PostTerminalPublicWebhookChain.CurrentBundle())}
	block, rest := pem.Decode(root)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", nil, nil, ErrBoundary
	}
	result.RootSHA256 = hashBytes(block.Bytes)
	for _, der := range chain {
		result.PeerDER_SHA256 = append(result.PeerDER_SHA256, hashBytes(der))
	}
	return result, host, root, chain, nil
}

func systemCABundleContains(raw, targetDER []byte) bool {
	rest := raw
	for len(bytes.TrimSpace(rest)) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return false
		}
		if bytes.Equal(block.Bytes, targetDER) {
			return true
		}
		rest = tail
	}
	return false
}

func observePublicWebhook(ctx context.Context, p admission.DIRRenewalPlan, cfg postTerminalIngressConfig, now time.Time) (*publicWebhookObservation, error) {
	expected, host, root, chain, e := publicObservationExpected(p, now)
	if e != nil || expected == nil {
		return expected, e
	}
	proof := p.PostTerminalPublicWebhookChain
	if cfg.PublicCertificate != proof.SourceCertificatePath || filepath.Clean(cfg.PublicCertificate) != cfg.PublicCertificate {
		return nil, ErrBoundary
	}
	// root path must be the real resolved system certificate, not an
	// invocation-supplied alternate trust file or a symlink into a private
	// custody domain. Independently confirm inclusion in Debian's active CA
	// trust bundle, not merely the presence of some file on disk.
	read := func() bool {
		bundle, e := postTerminalPublicRead(cfg.PublicCertificate, 64<<10)
		actualRoot, re := readPhysicalSystemCA(proof.SystemTrustRootPath, 64<<10)
		cas, ce := readPhysicalSystemCA("/etc/ssl/certs/ca-certificates.crt", 1<<20)
		r, tail := pem.Decode(actualRoot)
		if e != nil || re != nil || ce != nil || r == nil || r.Type != "CERTIFICATE" || len(bytes.TrimSpace(tail)) != 0 ||
			!bytes.Equal(bundle, proof.CurrentBundle()) || hashBytes(r.Bytes) != expected.RootSHA256 || !systemCABundleContains(cas, r.Bytes) {
			return false
		}
		return true
	}
	endpoint, e := netip.ParseAddrPort(cfg.PublicListen)
	if e != nil || !endpoint.Addr().Is4() || endpoint.String() != cfg.PublicListen || endpoint.Port() == 0 || !p.PublicWebhookSuccessorListenerMatches(cfg.PublicListen, now) || !read() {
		return nil, ErrBoundary
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return nil, ErrBoundary
	}
	dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: host,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) != len(chain) {
				return ErrBoundary
			}
			for i, cert := range state.PeerCertificates {
				if !bytes.Equal(cert.Raw, chain[i]) {
					return ErrBoundary
				}
			}
			return nil
		},
	}}
	conn, e := dial.DialContext(ctx, "tcp4", endpoint.String())
	if e != nil {
		return nil, ErrBoundary
	}
	conn.Close() // No HTTP request, no webhook delivery, no workload or state change.
	if !read() {
		return nil, ErrBoundary
	}
	return expected, nil
}

func validPhysicalPublicWebhook(observation *publicWebhookObservation, p admission.DIRRenewalPlan, now time.Time, config []byte) bool {
	expected, _, _, _, e := publicObservationExpected(p, now)
	if e != nil || !reflect.DeepEqual(observation, expected) {
		return false
	}
	var cfg postTerminalIngressConfig
	return gatewayrpc.Decode(bytes.NewReader(config), &cfg) == nil && p.PublicWebhookSuccessorListenerMatches(cfg.PublicListen, now)
}
