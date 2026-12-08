//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

func TestIncusMonitorTLSExistingObserverEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var samples atomic.Int32
	const host = "pressure-test"
	source, authority := pressureRuntimeTestSource(t, &samples)
	review, err := authority.Current(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	opt := enrolledmonitoring.OptIn{Enabled: true, Enrollment: review.Enrollment, Observer: review.Observer}
	run, err := newObserverPressureRuntime([]string{host}, map[string]*observerview.EnrolledPressureProjection{host: source})
	if err != nil {
		t.Fatal(err)
	}

	serverCA, clientCA := newGuardedGatewayTestCA(t), newGuardedGatewayTestCA(t)
	serverCert, _ := serverCA.mint(t, "observer-dashboard", false)
	clientCert, _ := clientCA.mint(t, "add-server-ts", true)
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}}
	clientTLS := &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: serverCA.roots}
	serverLeaf, ok := observerDashboardTLSLocalPin(serverTLS)
	if !ok {
		t.Fatal("server pin unavailable")
	}
	clientLeaf, ok := observerDashboardTLSLocalPin(clientTLS)
	if !ok {
		t.Fatal("client pin unavailable")
	}
	clientPin := hex.EncodeToString(clientLeaf[:])
	role, err := prepareObserverTimestampTLS(serverTLS, clientCA.roots, clientPin, []string{
		opt.Enrollment.DaemonSPKISHA256, opt.Enrollment.IncusClientSPKISHA256,
		opt.Observer.ServerSPKISHA256, opt.Observer.ClientSPKISHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	timestamp, err := run.tier2HeldTimestampHandler(observerTier2TimestampGrant{owner: ctx, clientSPKI: clientPin, opt: opt, review: authority}, observerTimestampTLSIdentity)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(role.route(http.NotFoundHandler(), timestamp))
	srv.TLS = role.config
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c, err := newIncusMonitorTLSClient(incusMonitorTLSRoute{address: srv.Listener.Addr().String(), serverName: "127.0.0.1",
		clientPin: clientPin, serverPin: hex.EncodeToString(serverLeaf[:]), approved: opt, authority: authority}, clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, v, err := c.livePressure(ctx, opt); err == nil || !v.IsZero() || samples.Load() != 0 {
		t.Fatal("request caused sampling or accepted a nonexistent sample")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		run.pollers[0].RunReviewed(ctx, func(owner context.Context) error {
			current, err := authority.Current(owner, host)
			if err != nil || current != review || !current.Allowed {
				return enrolledmonitoring.ErrUnavailable
			}
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("observer did not stop")
		}
	})
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for run.pollers[0].View(ctx).Stage != observerview.PressureCurrent {
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("observer did not hold a current sample")
		}
	}
	obs, stamp, err := c.livePressure(ctx, opt)
	if err != nil || obs != opt.Observer || stamp.IsZero() || samples.Load() != 1 {
		t.Fatalf("authenticated existing sample not returned: %v", err)
	}
	obs, again, err := c.livePressure(ctx, opt)
	if err != nil || obs != opt.Observer || !stamp.Equal(again) || samples.Load() != 1 {
		t.Fatal("repeat read created a new sample or lost scope")
	}
	authority.Withdraw()
	if _, v, err := c.livePressure(ctx, opt); err == nil || !v.IsZero() {
		t.Fatal("withdrawn authority returned a sample")
	}
}
