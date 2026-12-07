//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

type tier2TimestampIdentityTestKey struct{}
type tier2TimestampReviewFunc func(context.Context, string) (enrolledmonitoring.Review, error)

func (f tier2TimestampReviewFunc) Current(ctx context.Context, host string) (enrolledmonitoring.Review, error) {
	return f(ctx, host)
}

func timestampFixtureIdentity(ctx context.Context) (string, bool) {
	key, ok := ctx.Value(tier2TimestampIdentityTestKey{}).(string)
	return key, ok
}

func TestObserverTier2TimestampReusesCanonicalHeldSample(t *testing.T) {
	var calls atomic.Int32
	source, authority := pressureRuntimeTestSource(t, &calls)
	base, err := authority.Current(t.Context(), "pressure-test")
	if err != nil {
		t.Fatal(err)
	}
	run, err := newObserverPressureRuntime([]string{"pressure-test"}, map[string]*observerview.EnrolledPressureProjection{"pressure-test": source})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	grant := observerTier2TimestampGrant{owner: ctx, clientSPKI: strings.Repeat("2", 64),
		opt: enrolledmonitoring.OptIn{Enabled: true, Enrollment: base.Enrollment, Observer: base.Observer}, review: authority}
	h, err := run.tier2HeldTimestampHandler(grant, timestampFixtureIdentity)
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, observerTier2TimestampPath, nil)
		return r.WithContext(context.WithValue(ctx, tier2TimestampIdentityTestKey{}, grant.clientSPKI))
	}
	assertRefusal := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request())
		if w.Code != status || w.Body.Len() != 0 || w.Header().Get("Content-Length") != "0" {
			t.Fatalf("refusal leaked a payload: %d %q", w.Code, w.Body.String())
		}
	}
	assertRefusal(http.StatusServiceUnavailable)
	if calls.Load() != 0 {
		t.Fatal("HTTP request started a sample")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		run.pollers[0].RunReviewed(ctx, func(scope context.Context) error {
			review, err := authority.Current(scope, base.Enrollment.HostID)
			if err != nil || review != base {
				return enrolledmonitoring.ErrUnavailable
			}
			return nil
		})
	}()
	finish := time.NewTimer(5 * time.Second)
	defer finish.Stop()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-finish.C:
			t.Fatal("runtime never held a sample")
		case <-tick.C:
		}
		if v := run.pollers[0].View(ctx); v.Status == "current" && v.Stage == observerview.PressureCurrent {
			break
		}
	}
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request())
		at, err := observerview.ParseHeldMonitorPeerReply(w.Body.Bytes(), time.Now())
		if w.Code != http.StatusOK || err != nil || at.IsZero() || w.Body.Len() != 9 ||
			w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Content-Length") != "9" ||
			w.Header().Get("Cache-Control") != "no-store" || calls.Load() != 1 {
			t.Fatalf("unexpected timestamp operation: %d %v %v %d", w.Code, at, err, calls.Load())
		}
	}
	read := 0
	rotating := grant
	rotating.review = tier2TimestampReviewFunc(func(ctx context.Context, host string) (enrolledmonitoring.Review, error) {
		v, err := authority.Current(ctx, host)
		read++
		if read > 1 {
			v.Generation++
		}
		return v, err
	})
	rotated, err := run.tier2HeldTimestampHandler(rotating, timestampFixtureIdentity)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	rotated.ServeHTTP(w, request())
	if read != 2 || w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatal("handler returned a held observation across generation rotation")
	}
	authority.Withdraw()
	assertRefusal(http.StatusServiceUnavailable)
	cancel()
	assertRefusal(http.StatusServiceUnavailable)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not shut down")
	}
}

func TestObserverTier2TimestampRefusesRouteBodyAndUntrustedIdentity(t *testing.T) {
	var calls atomic.Int32
	source, authority := pressureRuntimeTestSource(t, &calls)
	view, err := authority.Current(t.Context(), "pressure-test")
	if err != nil {
		t.Fatal(err)
	}
	run, err := newObserverPressureRuntime([]string{"pressure-test"}, map[string]*observerview.EnrolledPressureProjection{"pressure-test": source})
	if err != nil {
		t.Fatal(err)
	}
	grant := observerTier2TimestampGrant{owner: t.Context(), clientSPKI: strings.Repeat("2", 64),
		opt: enrolledmonitoring.OptIn{Enabled: true, Enrollment: view.Enrollment, Observer: view.Observer},
		review: tier2TimestampReviewFunc(func(context.Context, string) (enrolledmonitoring.Review, error) {
			t.Error("unverified HTTP input reached authority")
			return enrolledmonitoring.Review{}, enrolledmonitoring.ErrUnavailable
		})}
	h, err := run.tier2HeldTimestampHandler(grant, timestampFixtureIdentity)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, method, path string
		change             func(*http.Request)
		key                string
		want               int
	}{
		{"get", http.MethodGet, observerTier2TimestampPath, nil, grant.clientSPKI, 400},
		{"query", http.MethodPost, observerTier2TimestampPath + "?", nil, grant.clientSPKI, 400},
		{"alias", http.MethodPost, strings.Replace(observerTier2TimestampPath, "/internal/", "/%69nternal/", 1), nil, grant.clientSPKI, 400},
		{"dashboard", http.MethodPost, observerview.Path, nil, grant.clientSPKI, 400},
		{"body", http.MethodPost, observerTier2TimestampPath, func(r *http.Request) { r.ContentLength = 1 }, grant.clientSPKI, 400},
		{"chunked", http.MethodPost, observerTier2TimestampPath, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, grant.clientSPKI, 400},
		{"dashboard-token", http.MethodPost, observerTier2TimestampPath, func(r *http.Request) { r.Header.Set("Authorization", "Bearer unrelated") }, grant.clientSPKI, 400},
		{"wrong-role", http.MethodPost, observerTier2TimestampPath, nil, strings.Repeat("3", 64), 403},
		{"unclassified-cert", http.MethodPost, observerTier2TimestampPath, func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}} }, "", 403},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.path, nil)
			if c.key != "" {
				req = req.WithContext(context.WithValue(req.Context(), tier2TimestampIdentityTestKey{}, c.key))
			}
			if c.change != nil {
				c.change(req)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != c.want || w.Body.Len() != 0 {
				t.Fatalf("got %d / %q", w.Code, w.Body.String())
			}
		})
	}
	grant.clientSPKI = view.Observer.ClientSPKISHA256
	if h, err := run.tier2HeldTimestampHandler(grant, timestampFixtureIdentity); err == nil || h != nil {
		t.Fatal("observer's collector credential was accepted as dedicated Add Server client")
	}
}
