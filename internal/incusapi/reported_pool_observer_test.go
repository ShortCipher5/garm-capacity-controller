package incusapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseReportedPoolSpace(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		total, used uint64
	}{
		{"exact uint64", `{"type":"sync","status_code":200,"metadata":{"space":{"total":18446744073709551615,"used":9007199254740993},"inodes":{"used":100,"total":110}}}`, math.MaxUint64, 9007199254740993},
		{"explicit zero", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":0}}}`, 42, 0},
		{"upstream omitted zero", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42}}}`, 42, 0},
		{"invalid data", "not-json", 0, 0},
		{"missing space", `{"type":"sync","status_code":200,"metadata":{"inodes":{"total":42,"used":9}}}`, 0, 0},
		{"total unknown", `{"type":"sync","status_code":200,"metadata":{"space":{"used":7}}}`, 0, 0},
		{"zero total", `{"type":"sync","status_code":200,"metadata":{"space":{"total":0}}}`, 0, 0},
		{"null used", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":null}}}`, 0, 0},
		{"duplicate used", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":9,"used":0}}}`, 0, 0},
		{"case drift", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"Used":9}}}`, 0, 0},
		{"invalid order", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":43}}}`, 0, 0},
		{"non-integral used", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":0.0}}}`, 0, 0},
		{"negative used", `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":-1}}}`, 0, 0},
		{"uint64 overflow", `{"type":"sync","status_code":200,"metadata":{"space":{"total":18446744073709551616}}}`, 0, 0},
		{"async", `{"type":"async","status_code":100,"metadata":{"space":{"total":42}}}`, 0, 0},
		{"error envelope", `{"type":"sync","status_code":403,"metadata":{"space":{"total":42}}}`, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := parseReportedPoolSpace([]byte(tc.body))
			if tc.total == 0 {
				if !errors.Is(err, ErrResponse) || data != (ReportedPoolSpace{}) {
					t.Fatalf("bad response yielded %+v, %v", data, err)
				}
				return
			}
			if err != nil || data != (ReportedPoolSpace{tc.total, tc.used}) {
				t.Fatalf("expected %d/%d, got %+v, %v", tc.total, tc.used, data, err)
			}
		})
	}
}

func TestReportedPoolObserverPinnedFixedRequestAndFailure(t *testing.T) {
	var seen, mode atomic.Int32
	const dns = "pinned-native-incus"
	srv, creds := tlsFixtureWithDNSName(t, dns, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/1.0/storage-pools/runner-data/resources" ||
			r.TLS == nil || r.TLS.ServerName != dns || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Accept") != "application/json" {
			t.Error("unexpected method, route or authenticated transport")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch mode.Load() {
		case 1:
			http.Error(w, "fixture denial", http.StatusForbidden)
		case 2:
			http.Redirect(w, r, "/1.0/instances", http.StatusTemporaryRedirect)
		case 3:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, strings.Repeat("x", maxReportedPoolBody+1))
		case 4:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, `{"type":"sync","status_code":200,"metadata":{"space":{"total":42,"used":0}}}`)
		default:
			writeSync(w, map[string]any{"space": map[string]uint64{"total": math.MaxUint64, "used": 9007199254740993}})
		}
	}))
	leaf, err := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
	wrongPin := strings.Repeat("1", 64)
	for _, tc := range [][2]string{
		{srv.URL, "../no"}, {srv.URL, "ok?target=other"}, {srv.URL, "ok%2fother"}, {srv.URL, ""},
		{srv.URL + "/foreign", "ok"}, {srv.URL + "/%2f", "ok"}, {srv.URL + "?", "ok"}, {srv.URL + "?target=other", "ok"}, {srv.URL + "#", "ok"},
		{"https://localhost", "ok"}, {"https://0.0.0.0", "ok"}, {"https://127.0.0.1:0", "ok"}, {"http://127.0.0.1", "ok"},
	} {
		if m, e := NewReportedPoolObserver(tc[0], tc[1], pin, dns, creds); m != nil || !errors.Is(e, ErrConfiguration) {
			t.Errorf("unbound input accepted: %v %v", tc, e)
		}
	}
	newObserver := func(a, b string) *ReportedPoolObserver {
		t.Helper()
		m, e := NewReportedPoolObserver(srv.URL, "runner-data", a, b, creds)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(m.Close)
		return m
	}
	for _, m := range []*ReportedPoolObserver{newObserver(wrongPin, dns), newObserver(pin, "wrong-incus-san"), newObserver(pin, "")} {
		if got, e := m.ReadReportedPoolSpace(t.Context()); got != (ReportedPoolSpace{}) || !errors.Is(e, ErrTransport) || seen.Load() != 0 {
			t.Fatalf("bad CA/name/pin reached HTTP, got %+v %v", got, e)
		}
	}
	m := newObserver(pin, dns)
	if got, e := m.ReadReportedPoolSpace(t.Context()); got != (ReportedPoolSpace{math.MaxUint64, 9007199254740993}) || e != nil || seen.Load() != 1 {
		t.Fatalf("pinned fixed read failed: %+v %v", got, e)
	}
	for i, want := range []error{ErrTransport, ErrTransport, ErrResponse, ErrResponse} {
		mode.Store(int32(i + 1))
		if got, e := m.ReadReportedPoolSpace(t.Context()); got != (ReportedPoolSpace{}) || !errors.Is(e, want) || seen.Load() != int32(i+2) {
			t.Fatalf("negative %d produced a value or used alternate route: %+v %v", i, got, e)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, e := m.ReadReportedPoolSpace(ctx); got != (ReportedPoolSpace{}) || !errors.Is(e, ErrTransport) || seen.Load() != 5 {
		t.Fatalf("canceled read produced a value or connected: %+v %v", got, e)
	}
}
