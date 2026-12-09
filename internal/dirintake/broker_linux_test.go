//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type brokerTestEnv struct {
	root       string
	stateDir   string
	anchorPath string
	binding    writeranchor.Binding
	enrollment BrokerEnrollment
	target     admission.GuardedDirDrainTarget
	signer     ed25519.PrivateKey
	pub        ed25519.PublicKey
}

func newBrokerTestEnv(t *testing.T) *brokerTestEnv {
	t.Helper()
	root, err := os.MkdirTemp(".", ".dir-intake-broker-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	anchorDir := filepath.Join(root, "anchor")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(anchorDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := testDrainTarget()
	enrollment := BrokerEnrollment{
		Allocation: target.Original.PreStart.Allocation,
		Paths: remotedisktelemetry.GuardedDirPaths{
			BackingDirectory: "/fixture/backing",
			BackingFile:      "/fixture/backing/alloc.img",
			SourceDirectory:  "/fixture/source",
		},
		RunnerID:               target.RunnerID,
		RunnerName:             target.Original.PreStart.NativeName,
		AllowedUpstreamHosts:   []string{"broker.actions.githubusercontent.com", "*.actions.githubusercontent.com"},
		RequireLocalSettlement: true,
		InitialHead:            writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("1", 64)},
	}
	binding := writeranchor.Binding{
		Authority: strings.Repeat("a", 64),
		Scope:     strings.Repeat("b", 64),
		Lineage:   strings.Repeat("c", 64),
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, ed25519.SeedSize))
	return &brokerTestEnv{
		root:       root,
		stateDir:   stateDir,
		anchorPath: filepath.Join(anchorDir, "intake-anchor.db"),
		binding:    binding,
		enrollment: enrollment,
		target:     target,
		signer:     signer,
		pub:        signer.Public().(ed25519.PublicKey),
	}
}

func TestBrokerConcurrentAssignmentIncludedAndSettled(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatalf("ProvisionBroker failed: %v", err)
	}

	pollEntered := make(chan struct{})
	releasePoll := make(chan struct{})
	var upstreamPolls atomic.Int32
	var upstreamAcquires atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/message":
			n := upstreamPolls.Add(1)
			if n == 1 {
				close(pollEntered)
				<-releasePoll
				_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-concurrent-1","run_service_url":"https://pipelines.actions.githubusercontent.com/run"}`))
				return
			}
			t.Errorf("unexpected second upstream poll reached GitHub (count=%d)", n)
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acquirejob"):
			upstreamAcquires.Add(1)
			w.Header().Set("x-plan-id", "plan-abc-123")
			_, _ = w.Write([]byte(`{
				"plan": {"planId": "plan-abc-123"},
				"jobId": "job-guid-1",
				"variables": {
					"github.repository_id": 30,
					"github.run_id": 50,
					"github.run_attempt": 2,
					"github_job_id": 60
				}
			}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	var jobCompleted atomic.Bool
	var localSettled atomic.Bool
	localSHA := strings.Repeat("7", 64)

	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		UpstreamBaseURL: upstream.URL,
		VerifyJob: func(context.Context, admission.GuardedDirDrainTarget) error {
			if !jobCompleted.Load() {
				return ErrIntakePending
			}
			return nil
		},
		LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
			if !localSettled.Load() {
				return "", ErrIntakePending
			}
			return localSHA, nil
		},
	})
	if err != nil {
		t.Fatalf("OpenBroker failed: %v", err)
	}
	defer broker.Close()

	proxySrv := httptest.NewServer(broker.ProxyHandler())
	defer proxySrv.Close()

	// 1. Runner starts long-poll GET /message to GitHub via the mediating broker.
	pollDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/message", nil)
		req.Header.Set("X-Upstream-Host", "broker.actions.githubusercontent.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			pollDone <- 0
			return
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		pollDone <- resp.StatusCode
	}()
	<-pollEntered

	// 2. Operator/owner invokes CloseAndSettle concurrently while GET /message is in flight!
	closeResult := make(chan error, 1)
	go func() {
		_, err := broker.CloseAndSettle(ctx, AuthorityRequest{
			Target:    env.target,
			Challenge: strings.Repeat("a", 64),
		})
		closeResult <- err
	}()

	// Wait until broker durably entered SEALING.
	deadline := time.Now().Add(2 * time.Second)
	for broker.State() != BrokerStateSealing && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if broker.State() != BrokerStateSealing {
		t.Fatalf("expected broker state sealing, got %q", broker.State())
	}

	// 3. A NEW intake poll arriving AFTER sealing MUST be rejected locally (403) without touching upstream!
	req2, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/message", nil)
	req2.Header.Set("X-Upstream-Host", "broker.actions.githubusercontent.com")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("post-seal poll was not rejected with 403: resp=%v err=%v", resp2, err)
	}
	resp2.Body.Close()

	// 4. Upstream GitHub delivers a CONCURRENT job assignment on the already-in-flight poll!
	close(releasePoll)
	if code := <-pollDone; code != http.StatusOK {
		t.Fatalf("in-flight poll failed: status=%d", code)
	}
	// CloseAndSettle MUST NOT certify yet because the concurrent assignment was included!
	if err := <-closeResult; !errors.Is(err, ErrIntakePending) {
		t.Fatalf("CloseAndSettle did not hold for concurrent assignment: %v", err)
	}
	if broker.State() != BrokerStateSealed {
		t.Fatalf("expected broker state sealed, got %q", broker.State())
	}
	if got := len(broker.AcceptedAssignments()); got != 1 {
		t.Fatalf("expected 1 durably recorded concurrent assignment, got %d", got)
	}

	// 5. Runner calls POST /acquirejob for the exact notified concurrent RunnerRequestID.
	// An unrelated acquirejob MUST be rejected with 403.
	badAcq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/run/acquirejob", strings.NewReader(`{"jobMessageId":"req-unrelated"}`))
	badAcq.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	badResp, err := http.DefaultClient.Do(badAcq)
	if err != nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unrelated acquirejob was not blocked: %v %v", badResp, err)
	}
	badResp.Body.Close()

	acqReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/run/acquirejob", strings.NewReader(`{"jobMessageId":"req-concurrent-1"}`))
	acqReq.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	acqResp, err := http.DefaultClient.Do(acqReq)
	if err != nil || acqResp.StatusCode != http.StatusOK {
		t.Fatalf("matching concurrent acquirejob failed: %v %v", acqResp, err)
	}
	acqResp.Body.Close()

	// 6. Still pending before completejob, before GitHub VerifyJob, and before local protectedinit corroboration!
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("b", 64)}); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("settled before broker completejob: %v", err)
	}

	compReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/run/completejob", strings.NewReader(`{"planId":"plan-abc-123"}`))
	compReq.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	compResp, err := http.DefaultClient.Do(compReq)
	if err != nil || compResp.StatusCode != http.StatusOK {
		t.Fatalf("completejob failed: %v %v", compResp, err)
	}
	compResp.Body.Close()

	// Delayed GitHub REST completion -> STILL pending!
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("b", 64)}); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("settled before authenticated GitHub completion: %v", err)
	}
	jobCompleted.Store(true)

	// Missing protected guest terminal corroboration -> STILL pending!
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("b", 64)}); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("settled before protected guest settlement corroboration: %v", err)
	}
	localSettled.Store(true)

	// 7. All conditions satisfied -> CloseAndSettle commits SETTLED and signs verified fence!
	ch1 := strings.Repeat("c", 64)
	env1, err := broker.CloseAndSettle(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             ch1,
	})
	if err != nil {
		t.Fatalf("CloseAndSettle failed once all evidence ready: %v", err)
	}
	raw1, _ := json.Marshal(env1)
	v1, err := VerifyDirIntakeFence(raw1, env.pub, env.target, localSHA, ch1, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyDirIntakeFence failed: %v", err)
	}

	// 8. Lost ACK / duplicate call recovery by exact readback -> identical FenceID and ClosedAt!
	ch2 := strings.Repeat("d", 64)
	env2, err := broker.CloseAndSettle(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             ch2,
	})
	if err != nil {
		t.Fatalf("duplicate CloseAndSettle readback failed: %v", err)
	}
	if env2.Statement.FenceID != v1.FenceID() || !env2.Statement.ClosedAt.Equal(v1.ClosedAt()) {
		t.Fatalf("lost-ACK readback altered fence: %+v vs %+v", env2.Statement, v1.Statement())
	}
	ch3 := strings.Repeat("e", 64)
	env3, err := broker.VerifyClosed(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             ch3,
	})
	if err != nil || env3.Statement.FenceID != v1.FenceID() {
		t.Fatalf("VerifyClosed readback failed: %+v %v", env3, err)
	}

	// 9. Restart & rollback/restore resistance against independent writeranchor.Store!
	settledHead := broker.state.Settled.SettledHead
	if err := broker.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopening with stale Epoch-1 PinnedHead MUST fail!
	if _, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
	}); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("stale Epoch-1 startup pin did not fail closed on restart: %v", err)
	}
	// Reopening with current Epoch-2 SettledHead preserves exact readback!
	reopened, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      settledHead,
		Signer:          env.signer,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
	})
	if err != nil {
		t.Fatalf("reopen at settled head failed: %v", err)
	}
	defer reopened.Close()
	env4, err := reopened.VerifyClosed(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             strings.Repeat("f", 64),
	})
	if err != nil || env4.Statement.FenceID != v1.FenceID() {
		t.Fatalf("reopened VerifyClosed mismatch: %+v %v", env4, err)
	}
	if upstreamPolls.Load() != 1 || upstreamAcquires.Load() != 1 {
		t.Fatalf("unexpected upstream call counts: polls=%d acquires=%d", upstreamPolls.Load(), upstreamAcquires.Load())
	}
}

func TestBrokerLostUpstreamReplyAndCrashHoldPermanently(t *testing.T) {
	ctx := t.Context()

	t.Run("lost_upstream_reply_marks_ambiguous_held", func(t *testing.T) {
		env := newBrokerTestEnv(t)
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		// Upstream immediately closes TCP connection without replying (lost reply).
		broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer broken.Close()

		broker, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:      env.enrollment,
			StateDir:        env.stateDir,
			AnchorPath:      env.anchorPath,
			AnchorBinding:   env.binding,
			PinnedHead:      env.enrollment.InitialHead,
			Signer:          env.signer,
			UpstreamBaseURL: broken.URL,
			VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return strings.Repeat("7", 64), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Close()

		proxy := httptest.NewServer(broker.ProxyHandler())
		defer proxy.Close()

		req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/message", nil)
		req.Header.Set("X-Upstream-Host", "broker.actions.githubusercontent.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 on lost upstream reply, got %v %v", resp, err)
		}
		resp.Body.Close()

		if broker.State() != BrokerStateAmbiguousHeld {
			t.Fatalf("expected ambiguous_held, got %q", broker.State())
		}
		if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("ambiguous_held broker allowed CloseAndSettle: %v", err)
		}
	})

	t.Run("crash_with_inflight_poll_locks_ambiguous_on_restart", func(t *testing.T) {
		env := newBrokerTestEnv(t)
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		// Simulate crash leaving InFlight != nil on disk.
		dir, err := openBrokerDir(env.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		st, err := loadBrokerState(dir)
		if err != nil {
			dir.Close()
			t.Fatal(err)
		}
		st.InFlight = &InFlightIntake{ID: strings.Repeat("9", 64), Kind: "poll_v2", StartedAt: time.Now().UTC()}
		if err := writeBrokerState(dir, st); err != nil {
			dir.Close()
			t.Fatal(err)
		}
		dir.Close()

		reopened, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:    env.enrollment,
			StateDir:      env.stateDir,
			AnchorPath:    env.anchorPath,
			AnchorBinding: env.binding,
			PinnedHead:    env.enrollment.InitialHead,
			Signer:        env.signer,
			VerifyJob:     func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if reopened.State() != BrokerStateAmbiguousHeld {
			t.Fatalf("crash recovery did not lock ambiguous_held: %q", reopened.State())
		}
		if _, err := reopened.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("crashed ambiguous broker certified closure: %v", err)
		}
	})
}

func TestBrokerRejectsReplacementAndMismatchedJob(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/messages"):
			// V1 job assignment for a DIFFERENT run_id (999 instead of 50)
			_, _ = w.Write([]byte(`{"messageType":"PipelineAgentJobRequest","plan":{"planId":"p1"},"variables":{"github.run_id":999,"github.run_attempt":1,"github.repository_id":30,"github_job_id":60}}`))
		case strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return strings.Repeat("7", 64), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	proxy := httptest.NewServer(broker.ProxyHandler())
	defer proxy.Close()

	// Session creation with wrong numeric RunnerID (same-name replacement) MUST be rejected with 403!
	badSess, _ := http.NewRequest(http.MethodPost, proxy.URL+"/_apis/distributedtask/pools/1/sessions", strings.NewReader(`{"agent":{"id":999,"name":"runner-original"}}`))
	badSess.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	resp, err := http.DefaultClient.Do(badSess)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong numeric runner ID session was not rejected: %v %v", resp, err)
	}
	resp.Body.Close()

	// Replacement target in CloseAndSettle (different RunnerID) MUST conflict!
	wrongRunner := env.target
	wrongRunner.RunnerID = 999
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: wrongRunner, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("wrong numeric runner target did not conflict: %v", err)
	}

	// Receive V1 assignment with run_id=999, complete it, then try CloseAndSettle with run_id=50 -> MUST conflict!
	pollReq, _ := http.NewRequest(http.MethodGet, proxy.URL+"/_apis/distributedtask/pools/1/messages", nil)
	pollReq.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	pResp, err := http.DefaultClient.Do(pollReq)
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("v1 poll failed: %v %v", pResp, err)
	}
	pResp.Body.Close()

	compReq, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{"planId":"p1"}`))
	compReq.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	cResp, err := http.DefaultClient.Do(compReq)
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("complete failed: %v %v", cResp, err)
	}
	cResp.Body.Close()

	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("mismatched run_id job did not conflict: %v", err)
	}
	if broker.State() != BrokerStateConflictHeld {
		t.Fatalf("expected conflict_held after run_id mismatch, got %q", broker.State())
	}
}

func TestBrokerEndToEndOverMTLSWithCoordinator(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}

	var jobCompleted atomic.Bool
	var localSettled atomic.Bool
	localSHA := strings.Repeat("7", 64)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/message":
			_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-mtls-1","run_service_url":"https://pipelines.actions.githubusercontent.com/run"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acquirejob"):
			_, _ = w.Write([]byte(`{"plan":{"planId":"plan-mtls-1"},"variables":{"github.repository_id":30,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	openBroker := func(head writeranchor.Head) *Broker {
		t.Helper()
		b, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:      env.enrollment,
			StateDir:        env.stateDir,
			AnchorPath:      env.anchorPath,
			AnchorBinding:   env.binding,
			PinnedHead:      head,
			Signer:          env.signer,
			UpstreamBaseURL: upstream.URL,
			VerifyJob: func(context.Context, admission.GuardedDirDrainTarget) error {
				if !jobCompleted.Load() {
					return ErrIntakePending
				}
				return nil
			},
			LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
				if !localSettled.Load() {
					return "", ErrIntakePending
				}
				return localSHA, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	broker := openBroker(env.enrollment.InitialHead)
	srv, ownerTLS, readerTLS := setupIntakeMTLS(t, broker)
	serverSPKI := writeranchor.CheckpointKey(srv.cert)

	ownerClient, err := NewAuthorityClient(srv.url, serverSPKI, ownerTLS, env.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient.Close()
	readerClient, err := NewAuthorityClient(srv.url, serverSPKI, readerTLS, env.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer readerClient.Close()

	ownerCoord := NewCoordinator(CoordinatorConfig{
		Authority:              ownerClient,
		RequireLocalSettlement: true,
		LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
			if !localSettled.Load() {
				return "", ErrIntakePending
			}
			return localSHA, nil
		},
	})
	writerCoord := NewCoordinator(CoordinatorConfig{
		Authority:              readerClient,
		RequireLocalSettlement: true,
		LocalObserver: func(context.Context, nativeidentity.DirPreStart) (string, error) {
			if !localSettled.Load() {
				return "", ErrIntakePending
			}
			return localSHA, nil
		},
	})

	proxy := httptest.NewServer(broker.ProxyHandler())
	defer proxy.Close()

	// Runner polls and acquires the actual job through the mediating broker.
	for _, step := range []struct {
		method string
		path   string
		host   string
		body   string
	}{
		{http.MethodGet, "/message", "broker.actions.githubusercontent.com", ""},
		{http.MethodPost, "/run/acquirejob", "pipelines.actions.githubusercontent.com", `{"runner_request_id":"req-mtls-1"}`},
		{http.MethodPost, "/run/completejob", "pipelines.actions.githubusercontent.com", `{"planId":"plan-mtls-1"}`},
	} {
		req, _ := http.NewRequest(step.method, proxy.URL+step.path, strings.NewReader(step.body))
		req.Header.Set("X-Upstream-Host", step.host)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s failed: %v %v", step.method, step.path, resp, err)
		}
		resp.Body.Close()
	}

	// While GitHub verification and local guest settlement are still pending, CloseAndSettle holds.
	if _, err := ownerCoord.CloseAndSettle(ctx, env.target); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("CloseAndSettle did not hold while pending: %v", err)
	}
	// Reader role is strictly rejected on CloseAndSettle even over mTLS.
	if _, err := readerClient.CloseAndSettle(ctx, env.target, localSHA); err == nil {
		t.Fatal("reader role allowed to call CloseAndSettle on real Broker")
	}

	// Complete GitHub verification and local guest settlement -> CloseAndSettle seals, settles, and advances anchor head.
	jobCompleted.Store(true)
	localSettled.Store(true)
	fenceID, err := ownerCoord.CloseAndSettle(ctx, env.target)
	if err != nil || !validHex32(fenceID) {
		t.Fatalf("CloseAndSettle over mTLS failed: %q %v", fenceID, err)
	}
	// Writer reader verifies the exact same fence ID and executes STOP/DELETE gate via WithClosed.
	verifiedFence, err := writerCoord.VerifyClosed(ctx, env.target)
	if err != nil || verifiedFence != fenceID {
		t.Fatalf("writer VerifyClosed over mTLS mismatch: %q vs %q (%v)", verifiedFence, fenceID, err)
	}
	dispatched := false
	if err := ownerCoord.WithClosed(ctx, env.target, fenceID, func(context.Context) error {
		dispatched = true
		return nil
	}); err != nil || !dispatched {
		t.Fatalf("WithClosed failed with valid broker fence: dispatched=%v err=%v", dispatched, err)
	}

	// Simulate broker restart: old Epoch-1 head is rejected, Epoch-2 head serves exact lost-ACK readback over mTLS.
	head2 := broker.state.Settled.SettledHead
	if head2.Epoch != 2 {
		t.Fatalf("expected settled epoch 2, got %+v", head2)
	}
	srv.Close()
	if err := broker.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:    env.enrollment,
		StateDir:      env.stateDir,
		AnchorPath:    env.anchorPath,
		AnchorBinding: env.binding,
		PinnedHead:    env.enrollment.InitialHead,
		Signer:        env.signer,
		VerifyJob:     func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
	}); err == nil {
		t.Fatal("broker restart accepted stale Epoch-1 head")
	}

	reopened := openBroker(head2)
	defer reopened.Close()
	srv2, ownerTLS2, readerTLS2 := setupIntakeMTLS(t, reopened)
	defer srv2.Close()
	ownerClient2, err := NewAuthorityClient(srv2.url, writeranchor.CheckpointKey(srv2.cert), ownerTLS2, env.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerClient2.Close()
	readerClient2, err := NewAuthorityClient(srv2.url, writeranchor.CheckpointKey(srv2.cert), readerTLS2, env.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer readerClient2.Close()

	// Exact lost-ACK readback after restart returns the identical fenceID.
	reRead, err := readerClient2.VerifyClosed(ctx, env.target, localSHA)
	if err != nil {
		t.Fatalf("lost-ACK readback over mTLS after restart failed: %v", err)
	}
	if reRead.FenceID() != fenceID {
		t.Fatalf("lost-ACK readback changed fence ID: %q vs %q", reRead.FenceID(), fenceID)
	}
	reClose, err := ownerClient2.CloseAndSettle(ctx, env.target, localSHA)
	if err != nil || reClose.FenceID() != fenceID {
		t.Fatalf("idempotent CloseAndSettle after restart failed: %+v %v", reClose, err)
	}
}
