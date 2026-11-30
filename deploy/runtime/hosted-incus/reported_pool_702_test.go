package hostedincus

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

func TestHostedIncusReportedPool702(t *testing.T) {
	dir := os.Getenv("GCC_HOSTED_REPORTED_POOL_DIR")
	if dir == "" {
		t.Skip("requires the disposable native hosted fixture")
	}
	pool := os.Getenv("GCC_HOSTED_REPORTED_POOL")
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		!strings.HasPrefix(pool, "garm-ci-reported-") || !filepath.IsAbs(dir) {
		t.Fatal("unsafe native pool fixture selection")
	}
	cert, err := os.ReadFile(filepath.Join(dir, "daemon.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	block, _ := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" || !roots.AppendCertsFromPEM(cert) {
		t.Fatal("bad native fixture trust")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	content, err := os.ReadFile(filepath.Join(dir, "total"))
	if err != nil {
		t.Fatal(err)
	}
	total, err := strconv.ParseUint(strings.TrimSpace(string(content)), 10, 64)
	if err != nil || total == 0 {
		t.Fatal("bad independently read native capacity")
	}
	client := func(role, p string) *incusapi.ReportedPoolObserver {
		t.Helper()
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, role+".pem"), filepath.Join(dir, role+".key"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := incusapi.NewReportedPoolObserver("https://127.0.0.1:8443", pool, p, "", &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	if got, err := client("allowed", pin).ReadReportedPoolSpace(t.Context()); err != nil || got.TotalBytes != total || got.UsedBytes > total {
		t.Fatalf("did not receive actual raw counters without a runner: %+v %v", got, err)
	}
	for _, c := range []*incusapi.ReportedPoolObserver{client("denied", pin), client("allowed", strings.Repeat("1", 64))} {
		if got, err := c.ReadReportedPoolSpace(t.Context()); !errors.Is(err, incusapi.ErrTransport) || got != (incusapi.ReportedPoolSpace{}) {
			t.Fatal("denied authorization or incorrect pin published a number")
		}
	}
}
