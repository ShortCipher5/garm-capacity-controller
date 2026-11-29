package incusapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPinnedOnboardingDNSOnlyDaemon(t *testing.T) {
	const dns = "disposable.incus.test"
	var seen atomic.Int32
	var srv *httptest.Server
	var creds *tls.Config
	srv, creds = tlsFixtureWithDNSName(t, dns, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.TLS.ServerName != dns || r.Method != "GET" || r.URL.Path != "/1.0" {
			t.Error("unexpected route")
		}
		writeSync(w, physicalRoot(srv))
	}))
	pin := fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo))
	ctx := context.Background()
	for _, tc := range []struct {
		name, pin string
		allowed   bool
	}{
		{"", pin, false}, {"other.incus.test", pin, false}, {dns, strings.Repeat("0", 64), false}, {dns, pin, true},
	} {
		c, e := NewObserverWithServerName(srv.URL, "runners", tc.pin, tc.name, creds)
		if e != nil {
			t.Fatal(e)
		}
		if _, err := c.request(ctx, http.MethodPost, "/1.0/instances", nil, nil); !errors.Is(err, ErrUnsupported) {
			t.Fatal("onboarding observer accepted mutation", err)
		}
		id, e := c.PhysicalIdentity(ctx)
		c.Close()
		if (e == nil) != tc.allowed || id.Valid() != tc.allowed {
			t.Fatalf("name %q: %v", tc.name, e)
		}
		if tc.allowed && (id.CertificateFingerprint() != fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().Raw)) || id.ServerVersion() != "6.0.4") {
			t.Fatal("SSH parity inputs lost")
		}
		if !tc.allowed && seen.Load() != 0 {
			t.Fatal("unverified daemon reached HTTP")
		}
	}
	if seen.Load() != 1 {
		t.Fatal("count", seen.Load())
	}
	if c, e := NewObserverWithServerName(srv.URL, "runners", "", dns, creds); e == nil || c != nil {
		t.Fatal("unbound server key")
	}
}
