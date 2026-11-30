package incussetup

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestReviewedBootstrapPolicy(t *testing.T) {
	pub, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture-client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	sign := func() []byte {
		der, e := x509.CreateCertificate(rand.Reader, template, template, pub, k)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	cert := sign()
	b, e := NewConnectorBootstrap("runner-scope", "10.40.0.7:8443", cert)
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct{ p, a string }{{"default", b.Listen}, {"new/escape", b.Listen}, {"UPPER", b.Listen}, {b.Project, "8.8.8.8:8443"}, {b.Project, "0.0.0.0:8443"}, {b.Project, "localhost:8443"}, {b.Project, "[::]:8443"}, {b.Project, "10.40.0.7:0"}, {b.Project, "10.40.0.7:08443"}} {
		if _, e := NewConnectorBootstrap(c.p, c.a, cert); e == nil {
			t.Errorf("accepted %v", c)
		}
	}
	r := Report{State: "pristine", Version: "6.0.4", Nonce: strings.Repeat("a", 64)}
	t1 := Target{Bootstrap: b}
	h := t1.Review(r)
	b.Project = "another-project"
	if t1.Review(r) == h {
		t.Fatal("review was not bound to project")
	}
	b.Project = "runner-scope"
	b.Fingerprint = strings.Repeat("0", 64)
	if b.valid() {
		t.Fatal("mismatched pinned client accepted")
	}
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if _, e := NewConnectorBootstrap("runner-scope", "10.40.0.7:8443", sign()); e == nil {
		t.Fatal("server-only leaf")
	}
}
