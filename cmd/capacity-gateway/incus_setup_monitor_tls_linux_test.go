//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
)

type incusMonitorAuthorityFunc func(context.Context, string) (enrolledmonitoring.Review, error)

func (f incusMonitorAuthorityFunc) Current(ctx context.Context, id string) (enrolledmonitoring.Review, error) {
	return f(ctx, id)
}

func incusMonitorTestOpt() enrolledmonitoring.OptIn {
	pin := func(x string) string { return strings.Repeat(x, 64) }
	return enrolledmonitoring.OptIn{Enabled: true,
		Enrollment: enrolledmonitoring.Enrollment{HostID: "joined-1", ReviewID: "review", ReviewRevision: pin("a"), ConnectionID: "conn", ConnectionRevision: 1,
			OriginSHA256: pin("b"), ScopeSHA256: pin("c"), DaemonSPKISHA256: pin("d"), IncusClientSPKISHA256: pin("e")},
		Observer: enrolledmonitoring.Observer{Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
			ServerSPKISHA256: pin("f"), ClientSPKISHA256: pin("1"), BootID: "0d9a465f-d56c-4de7-b777-04cafe753372"}}
}

func incusMonitorClientFixture(t *testing.T, handler http.Handler) (incusMonitorTLSRoute, *tls.Config) {
	t.Helper()
	serverCA, clientCA := newGuardedGatewayTestCA(t), newGuardedGatewayTestCA(t)
	srv, _ := serverCA.mint(t, "held-sample-server", false)
	client, _ := clientCA.mint(t, "held-sample-client", true)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srv},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA.roots}
	c := &tls.Config{Certificates: []tls.Certificate{client}, RootCAs: serverCA.roots}
	serverPin, sOK := observerDashboardTLSLocalPin(serverTLS)
	clientPin, cOK := observerDashboardTLSLocalPin(c)
	if !sOK || !cOK {
		t.Fatal("fixture has no pin")
	}
	hs := httptest.NewUnstartedServer(handler)
	hs.TLS = serverTLS
	hs.StartTLS()
	t.Cleanup(hs.Close)
	opt := incusMonitorTestOpt()
	authority := incusMonitorAuthorityFunc(func(ctx context.Context, id string) (enrolledmonitoring.Review, error) {
		if ctx.Err() != nil || id != opt.Enrollment.HostID {
			return enrolledmonitoring.Review{}, enrolledmonitoring.ErrUnavailable
		}
		now := time.Now()
		return enrolledmonitoring.Review{Allowed: true, Enrollment: opt.Enrollment, Observer: opt.Observer, Generation: 9, IncusAt: now, ObserverAt: now}, nil
	})
	return incusMonitorTLSRoute{address: hs.Listener.Addr().String(), serverName: "127.0.0.1",
		clientPin: hex.EncodeToString(clientPin[:]), serverPin: hex.EncodeToString(serverPin[:]),
		approved: opt, authority: authority}, c
}

func TestIncusMonitorTLSExactHeldTimestamp(t *testing.T) {
	at := time.Now().Add(-time.Second).UTC()
	packet := make([]byte, 9)
	packet[0] = 1
	binary.BigEndian.PutUint64(packet[1:], uint64(at.UnixNano()))
	var calls atomic.Int32
	r, c := incusMonitorClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.RequestURI != incusMonitorTimestampPath || r.ContentLength != 0 || r.URL.RawQuery != "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !r.Close {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", "9")
		_, _ = w.Write(packet)
	}))
	client, err := newIncusMonitorTLSClient(r, c)
	if err != nil {
		t.Fatal(err)
	}
	obs, got, err := client.livePressure(t.Context(), r.approved)
	if obs != r.approved.Observer || !got.Equal(at) || err != nil || calls.Load() != 1 {
		t.Fatalf("timestamp from exact source refused: %v %v (calls %d)", got, err, calls.Load())
	}
	wrong := r.approved
	wrong.Enrollment.HostID = "another"
	if _, v, err := client.livePressure(t.Context(), wrong); err == nil || !v.IsZero() || calls.Load() != 1 {
		t.Fatal("wrong target attempted request")
	}
}

func TestIncusMonitorTLSFailsClosed(t *testing.T) {
	for _, mode := range []string{"server-pin", "client-pin", "remote", "stale-review", "rotated", "redirect", "overlong", "future", "compressed", "cookie", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			r, c := incusMonitorClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "redirect" {
					http.Redirect(w, r, "/different-path", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Length", "9")
				if mode == "compressed" {
					w.Header().Set("Content-Encoding", "gzip")
				}
				if mode == "cookie" {
					w.Header().Set("Set-Cookie", "x=y")
				}
				n := 9
				if mode == "overlong" {
					n = 10
					w.Header().Set("Content-Length", "10")
				}
				raw := make([]byte, n)
				raw[0] = 1
				at := time.Now().Add(-time.Second)
				if mode == "future" {
					at = time.Now().Add(time.Minute)
				}
				binary.BigEndian.PutUint64(raw[1:], uint64(at.UnixNano()))
				_, _ = w.Write(raw)
			}))
			goodAuthority := r.authority
			var reads atomic.Int32
			r.authority = incusMonitorAuthorityFunc(func(ctx context.Context, id string) (enrolledmonitoring.Review, error) {
				v, err := goodAuthority.Current(ctx, id)
				if mode == "stale-review" {
					v.IncusAt = time.Now().Add(-2 * time.Minute)
				}
				if mode == "rotated" && reads.Add(1) > 1 {
					v.Generation++
				}
				return v, err
			})
			switch mode {
			case "server-pin":
				r.serverPin = strings.Repeat("5", 64)
			case "client-pin":
				r.clientPin = strings.Repeat("6", 64)
			case "remote":
				r.address = "192.0.2.44:443"
			}
			client, err := newIncusMonitorTLSClient(r, c)
			if mode == "client-pin" || mode == "remote" {
				if err == nil {
					t.Fatal("unapproved client configuration accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if _, when, err := client.livePressure(ctx, r.approved); err == nil || !when.IsZero() {
				t.Fatal("accepted invalid reply or authority")
			}
			want := int32(1)
			if mode == "server-pin" || mode == "stale-review" || mode == "canceled" {
				want = 0
			}
			if calls.Load() != want {
				t.Fatalf("calls=%d want=%d", calls.Load(), want)
			}
		})
	}
}
