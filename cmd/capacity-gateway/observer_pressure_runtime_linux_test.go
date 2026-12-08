//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

type pressureRuntimeSamplerFunc func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error)

func (f pressureRuntimeSamplerFunc) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	return f(ctx)
}

type pressureRuntimeStock struct{}

func (pressureRuntimeStock) Observe(context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{}, nil
}

func pressureRuntimeTestSource(t *testing.T, calls *atomic.Int32) (*observerview.EnrolledPressureProjection, *enrolledmonitoring.Projection) {
	t.Helper()
	return pressureRuntimeFixture(t, "pressure-test", calls, nil)
}

func pressureRuntimeFixture(t *testing.T, host string, calls *atomic.Int32, acquire func(context.Context)) (*observerview.EnrolledPressureProjection, *enrolledmonitoring.Projection) {
	t.Helper()
	pin := func(n string) string { return strings.Repeat(n, 64) }
	opt := enrolledmonitoring.OptIn{Enabled: true,
		Enrollment: enrolledmonitoring.Enrollment{HostID: host, ReviewID: "review", ReviewRevision: pin("a"),
			ConnectionID: "conn", ConnectionRevision: 1, OriginSHA256: pin("b"), ScopeSHA256: pin("c"),
			DaemonSPKISHA256: pin("d"), IncusClientSPKISHA256: pin("e")},
		Observer: enrolledmonitoring.Observer{Role: enrolledmonitoring.PressureObserverRole,
			Mode: enrolledmonitoring.PressureObserverMode, ServerSPKISHA256: pin("f"), ClientSPKISHA256: pin("1"),
			BootID: "10293847-1234-5678-9abc-def012345678"},
	}
	ePub, eKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oPub, oKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := enrolledmonitoring.NewPressureProjection(opt, ePub, oPub)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := projection.Begin()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(role enrolledmonitoring.ReviewRole, key ed25519.PrivateKey) enrolledmonitoring.Attestation {
		t.Helper()
		m, err := enrolledmonitoring.PressureAttestationMessage(role, challenge, challenge.Issued)
		if err != nil {
			t.Fatal(err)
		}
		return enrolledmonitoring.Attestation{Observed: challenge.Issued, Signature: ed25519.Sign(key, m)}
	}
	if err := projection.Accept(challenge, sign(enrolledmonitoring.EnrollmentReviewer, eKey), sign(enrolledmonitoring.ObserverReviewer, oKey)); err != nil {
		t.Fatal(err)
	}
	source, err := observerview.NewEnrolledPressureProjection(opt, projection, pressureRuntimeSamplerFunc(func(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		calls.Add(1)
		if acquire != nil {
			acquire(ctx)
		}
		zero := uint64(0)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{
			Observer: opt.Observer, ObservedAt: time.Now(), Value: hosthealth.HostPressureWireV1{
				BootID: opt.Observer.BootID, MemoryAvailableBytes: &zero,
			},
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return source, projection
}

func TestObserverPressureRuntimeUsesExistingPassiveHandler(t *testing.T) {
	var calls atomic.Int32
	source, review := pressureRuntimeTestSource(t, &calls)
	approved := []string{"pressure-test"}
	sources := map[string]*observerview.EnrolledPressureProjection{"pressure-test": source}
	runtime, err := newObserverPressureRuntime(approved, sources)
	if err != nil {
		t.Fatal(err)
	}
	// Neither the view nor the worker reads mutable caller inventory after startup.
	approved[0] = "changed"
	delete(sources, "pressure-test")
	token := strings.Repeat("a", 64)
	h, err := observerview.New(token, pressureRuntimeStock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := func(auth bool) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, observerview.Path, nil)
		if auth {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(w, request)
		return w
	}
	rows := func() []observerview.HostPressureRow {
		t.Helper()
		w := req(true)
		var body struct {
			Rows []observerview.HostPressureRow `json:"host_pressure"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("invalid observer response: %d %s", w.Code, w.Body.Bytes())
		}
		return body.Rows
	}
	unset, err := newObserverPressureRuntime(nil, nil)
	if err != nil || unset != nil {
		t.Fatal("unset pressure preparation was not inert")
	}
	unset.attach(h)
	if w := req(true); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "host_pressure") {
		t.Fatal("unset pressure changed existing observer schema")
	}
	runtime.attach(h)
	if w := req(false); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "host_pressure") {
		t.Fatal("pressure bypassed existing authentication")
	}
	if v := rows(); len(v) != 1 || v[0].Host != "pressure-test" || v[0].Status != "unavailable" || v[0].Readings != nil || calls.Load() != 0 {
		t.Fatalf("request started pressure acquisition or used mutable input: rows=%+v, calls=%d", v, calls.Load())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); runtime.run(ctx) }()
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		v := rows()
		if len(v) == 1 && v[0].Status == "current" {
			if got, ok := v[0].Readings["memoryAvailableBytes"]; !ok || got != 0 || calls.Load() != 1 {
				t.Fatalf("worker failed to preserve measured zero: %+v", v)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatal("supervisor did not expose its canonical poller sample")
		case <-tick.C:
		}
	}
	review.Withdraw()
	if v := rows(); len(v) != 1 || v[0].Status != "unavailable" || v[0].Readings != nil {
		t.Fatalf("withdrawn sample remained published: %+v", v)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pressure workers did not stop with their owner")
	}
	if v := rows(); len(v) != 1 || v[0].Status != "unavailable" || v[0].Readings != nil || calls.Load() != 1 {
		t.Fatalf("shutdown revived data or sampled again: rows=%+v, calls=%d", v, calls.Load())
	}
}

func TestObserverPressureRuntimeCancelDuringUncooperativeAcquisition(t *testing.T) {
	var readyCalls, blockedCalls atomic.Int32
	entered := make(chan context.Context, 1)
	unblock := make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	returning := make(chan struct{}, 1)
	blocked, _ := pressureRuntimeFixture(t, "pressure-blocked", &blockedCalls, func(ctx context.Context) {
		select {
		case entered <- ctx:
		default:
		}
		<-unblock // deliberately ignore ctx until the fixture releases it
		select {
		case returning <- struct{}{}:
		default:
		}
	})
	ready, _ := pressureRuntimeFixture(t, "pressure-ready", &readyCalls, nil)
	runtime, err := newObserverPressureRuntime([]string{"pressure-blocked", "pressure-ready"}, map[string]*observerview.EnrolledPressureProjection{
		"pressure-blocked": blocked, "pressure-ready": ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); runtime.run(ctx) }()
	var acquisitionCtx context.Context
	select {
	case acquisitionCtx = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("sampler did not enter the acquisition")
	}
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for runtime.dashboard.Snapshot(context.Background())[1].Status != "current" {
		select {
		case <-deadline:
			t.Fatal("the other source did not publish before cancellation")
		case <-tick.C:
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("observer supervision joined a sampler that ignored cancellation")
	}
	if acquisitionCtx.Err() == nil {
		t.Fatal("cancellation did not reach the active acquisition")
	}
	select {
	case <-returning:
		t.Fatal("blocked sampler unexpectedly returned before release")
	default:
	}
	assertHidden := func() {
		t.Helper()
		for _, row := range runtime.dashboard.Snapshot(context.Background()) {
			if row.Status != "unavailable" || row.Readings != nil || row.SampleExpiresAt != nil {
				t.Fatalf("canceled owner exposed data: %+v", row)
			}
		}
	}
	assertHidden()

	// Starting a different owner on this same canonical source must not
	// overlap its stalled acquisition, even if that owner is cooperative.
	poller, err := observerview.NewPressurePoller(blocked)
	if err != nil {
		t.Fatal(err)
	}
	competing, stopCompeting := context.WithCancel(context.Background())
	defer stopCompeting()
	contenderDone := make(chan struct{})
	go func() { defer close(contenderDone); poller.Run(competing) }()
	select {
	case <-contenderDone:
	case <-time.After(5 * time.Second):
		t.Fatal("another owner entered while the acquisition remained blocked")
	}
	release()
	select {
	case <-returning:
	case <-time.After(5 * time.Second):
		t.Fatal("released sampler did not return")
	}
	assertHidden()

	// Neither the original runtime nor a copied handle restarts workers.
	copied := *runtime
	restarted := make(chan struct{})
	go func() {
		defer close(restarted)
		runtime.run(competing)
		copied.run(competing)
	}()
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("a stopped pressure runtime restarted")
	}
	if blockedCalls.Load() != 1 || readyCalls.Load() != 1 {
		t.Fatalf("the canceled runtime reissued a sample: blocked=%d ready=%d", blockedCalls.Load(), readyCalls.Load())
	}
}

func TestObserverPressureRuntimeRejectsUnmatchedSource(t *testing.T) {
	var calls atomic.Int32
	src, _ := pressureRuntimeTestSource(t, &calls)
	if r, err := newObserverPressureRuntime([]string{"other"}, map[string]*observerview.EnrolledPressureProjection{"other": src}); r != nil ||
		!errors.Is(err, observerview.ErrPressureDashboardInventory) || calls.Load() != 0 {
		t.Fatal("reassigned source was accepted or sampled")
	}
}

type forbiddenPressureAddon struct{ t *testing.T }

func (f forbiddenPressureAddon) attach(*observerview.Handler) {
	f.t.Error("invalid startup attached pressure")
}
func (f forbiddenPressureAddon) run(context.Context) { f.t.Error("invalid startup started pressure") }

func TestObserverPressureAddonDoesNotStartBeforeStartupValidation(t *testing.T) {
	c := observerDashboardConfig{Listen: "192.0.2.1:1234"}
	err := serveObserverDashboardWithPressure(context.Background(), c, nil, forbiddenPressureAddon{t})
	if !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("unapproved listener did not fail closed: %v", err)
	}
}
