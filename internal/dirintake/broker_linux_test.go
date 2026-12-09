//go:build linux

package dirintake

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type brokerTestEnv struct {
	root        string
	stateDir    string
	anchorPath  string
	binding     writeranchor.Binding
	enrollment  BrokerEnrollment
	target      admission.GuardedDirDrainTarget
	signer      ed25519.PrivateKey
	pub         ed25519.PublicKey
	mediationCA *MediationCA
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
	certPEM, keyPEM, caSHA, err := GenerateMediationCA(target.Original.PreStart.NativeName, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadMediationCA(certPEM, keyPEM, caSHA)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := BrokerEnrollment{
		Allocation: target.Original.PreStart.Allocation,
		Paths: remotedisktelemetry.GuardedDirPaths{
			BackingDirectory: "/fixture/backing",
			BackingFile:      "/fixture/backing/alloc.img",
			SourceDirectory:  "/fixture/source",
		},
		RunnerID:               target.RunnerID,
		RunnerName:             target.Original.PreStart.NativeName,
		RunnerRelease:          protectedboot.PinnedRunnerRelease,
		RunnerArch:             "x64",
		RunnerArchiveSHA256:    protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
		ProtocolProfile:        PinnedRunnerProtocolProfile,
		WorkflowLane:           protectedboot.WorkflowLaneControlledTest,
		AllowedWorkflowIDs:     []int64{target.Job.Attempt.WorkflowID},
		AllowedUpstreamHosts:   []string{"broker.actions.githubusercontent.com", "*.actions.githubusercontent.com"},
		MediationCASHA256:      caSHA,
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
		root:        root,
		stateDir:    stateDir,
		anchorPath:  filepath.Join(anchorDir, "intake-anchor.db"),
		binding:     binding,
		enrollment:  enrollment,
		target:      target,
		signer:      signer,
		pub:         signer.Public().(ed25519.PublicKey),
		mediationCA: ca,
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
		MediationCA:     env.mediationCA,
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
		MediationCA:     env.mediationCA,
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
		MediationCA:     env.mediationCA,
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
			MediationCA:     env.mediationCA,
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
			MediationCA:   env.mediationCA,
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
		MediationCA:     env.mediationCA,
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
			MediationCA:     env.mediationCA,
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
		MediationCA:   env.mediationCA,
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

func TestBrokerTLSConnectEndToEndListenerTransport(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}

	var upstreamAuthSeen atomic.Bool
	const secretToken = "super-secret-jit-jwt-token-do-not-log"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+secretToken {
			upstreamAuthSeen.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/sessions":
			_, _ = w.Write([]byte(`{"sessionId":"sess-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/message":
			_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-tls-1","run_service_url":"https://pipelines.actions.githubusercontent.com/run"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acquirejob"):
			_, _ = w.Write([]byte(`{"plan":{"planId":"plan-tls-1"},"jobId":"job-guid-tls-1","variables":{"github.repository_id":30,"github.workflow_id":40,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	localSHA := strings.Repeat("7", 64)
	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		MediationCA:     env.mediationCA,
		Upstream:        upstream.Client().Transport,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	proxySrv := httptest.NewServer(broker.ProxyHandler())
	defer proxySrv.Close()
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Build a standard HTTPS client trusting ONLY the per-runner Name-Constrained
	// broker CA (exact same TLS-over-HTTP-CONNECT model as stock .NET Runner.Listener
	// configured with HTTPS_PROXY + SSL_CERT_FILE + SSL_CERT_DIR=/nonexistent).
	brokerCAPool := x509.NewCertPool()
	if !brokerCAPool.AppendCertsFromPEM(env.mediationCA.CertPEM()) {
		t.Fatal("failed to parse mediation CA PEM")
	}
	listenerClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: brokerCAPool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 10 * time.Second,
	}

	// 1. Direct HTTPS to upstream (bypassing broker) MUST FAIL TLS verification because
	// the listener trusts ONLY the per-runner broker CA!
	directClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: brokerCAPool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 5 * time.Second,
	}
	if _, err := directClient.Get(upstream.URL + "/message"); err == nil {
		t.Fatal("direct TLS connection succeeded despite broker-only trust store")
	}

	// 2. Non-control-plane CONNECT targets MUST be denied (403) — NOT a general-purpose proxy!
	for _, target := range []string{
		"https://github.com/owner/repo",
		"https://example.com/",
		"https://1.2.3.4/",
		"https://broker.actions.githubusercontent.com:8443/message",
	} {
		if resp, err := listenerClient.Get(target); err == nil {
			resp.Body.Close()
			t.Fatalf("non-control-plane CONNECT target %s was not refused (status=%d)", target, resp.StatusCode)
		}
	}

	// 3. SNI mismatch inside a CONNECT tunnel MUST fail TLS handshake!
	rawConn, err := net.DialTimeout("tcp", proxyURL.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(rawConn, "CONNECT broker.actions.githubusercontent.com:443 HTTP/1.1\r\nHost: broker.actions.githubusercontent.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		rawConn.Close()
		t.Fatalf("expected 200 CONNECT for allowed host, got %q (%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	sniMismatchConn := tls.Client(rawConn, &tls.Config{
		ServerName: "pipelines.actions.githubusercontent.com", // mismatch vs CONNECT broker...
		RootCAs:    brokerCAPool,
		MinVersion: tls.VersionTLS12,
	})
	if err := sniMismatchConn.Handshake(); err == nil {
		sniMismatchConn.Close()
		t.Fatal("CONNECT tunnel accepted mismatched TLS SNI")
	}
	rawConn.Close()

	// 4. Actual stock Runner.Listener control-plane calls over real TLS CONNECT reach
	// the broker in decrypted form, are validated, and produce a verified fence receipt!
	do := func(method, rawURL, body string) {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+secretToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := listenerClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s over TLS CONNECT failed: %v", method, rawURL, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s returned status %d", method, rawURL, resp.StatusCode)
		}
	}

	do(http.MethodPost, "https://broker.actions.githubusercontent.com/sessions", `{"agent":{"id":123,"name":"runner-original"}}`)
	do(http.MethodGet, "https://broker.actions.githubusercontent.com/message", "")
	do(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/acquirejob", `{"jobMessageId":"req-tls-1"}`)
	do(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/completejob", `{"planId":"plan-tls-1","jobId":"job-guid-tls-1","runner_id":123}`)

	if !upstreamAuthSeen.Load() {
		t.Fatal("upstream never received mediated listener traffic")
	}
	envReceipt, err := broker.CloseAndSettle(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatalf("CloseAndSettle after real TLS CONNECT flow failed: %v", err)
	}
	rawReceipt, err := json.Marshal(envReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirIntakeFence(rawReceipt, env.pub, env.target, localSHA, strings.Repeat("b", 64), time.Now().UTC()); err != nil {
		t.Fatalf("signed fence from TLS CONNECT flow failed verification: %v", err)
	}

	// 5. Verify zero credentials ever leaked into durable broker state!
	stateBytes, err := os.ReadFile(filepath.Join(env.stateDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateBytes), secretToken) {
		t.Fatal("bearer token leaked into broker state.json")
	}
}

func TestBrokerDeniesUnrecognizedControlPlaneByDefault(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		MediationCA:     env.mediationCA,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	proxy := httptest.NewServer(broker.ProxyHandler())
	defer proxy.Close()

	unrecognized := []struct {
		method string
		path   string
		host   string
	}{
		{http.MethodGet, "/arbitrary/path", "broker.actions.githubusercontent.com"},
		{http.MethodPost, "/unknown/endpoint", "pipelines.actions.githubusercontent.com"},
		{http.MethodPut, "/_apis/distributedtask/pools/1/messages", "pipelines.actions.githubusercontent.com"},
		{http.MethodDelete, "/unrelated/resource", "broker.actions.githubusercontent.com"},
		// Telemetry / renew MUST also be denied before any job is acquired!
		{http.MethodPost, "/_apis/distributedtask/hubs/actions/plans/p1/timelines/t1/records", "pipelines.actions.githubusercontent.com"},
		{http.MethodPost, "/run/renewjob", "pipelines.actions.githubusercontent.com"},
		// Non-control-plane host MUST be denied!
		{http.MethodGet, "/message", "github.com"},
	}
	for _, tc := range unrecognized {
		req, _ := http.NewRequest(tc.method, proxy.URL+tc.path, strings.NewReader(`{}`))
		req.Header.Set("X-Upstream-Host", tc.host)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s (%s) returned %d, want 403", tc.method, tc.path, tc.host, resp.StatusCode)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("unrecognized requests reached upstream %d times", upstreamHits.Load())
	}
}

func TestBrokerRemovesSingleAssignmentFallbackAndRequiresExactCompletion(t *testing.T) {
	ctx := t.Context()

	setupWithAcquiredJob := func(t *testing.T) (*brokerTestEnv, *Broker, *httptest.Server) {
		t.Helper()
		env := newBrokerTestEnv(t)
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/message"):
				_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-exact-1"}`))
			case strings.HasSuffix(r.URL.Path, "/acquirejob"):
				_, _ = w.Write([]byte(`{"plan":{"planId":"plan-exact-1"},"jobId":"job-guid-exact-1","variables":{"github.repository_id":30,"github.workflow_id":40,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
			case strings.HasSuffix(r.URL.Path, "/completejob"):
				_, _ = w.Write([]byte(`{"ok":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(upstream.Close)

		broker, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:      env.enrollment,
			StateDir:        env.stateDir,
			AnchorPath:      env.anchorPath,
			AnchorBinding:   env.binding,
			PinnedHead:      env.enrollment.InitialHead,
			Signer:          env.signer,
			MediationCA:     env.mediationCA,
			UpstreamBaseURL: upstream.URL,
			VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return strings.Repeat("7", 64), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = broker.Close() })

		proxy := httptest.NewServer(broker.ProxyHandler())
		t.Cleanup(proxy.Close)

		for _, s := range []struct{ m, p, h, b string }{
			{http.MethodGet, "/message", "broker.actions.githubusercontent.com", ""},
			{http.MethodPost, "/run/acquirejob", "pipelines.actions.githubusercontent.com", `{"jobMessageId":"req-exact-1"}`},
		} {
			req, _ := http.NewRequest(s.m, proxy.URL+s.p, strings.NewReader(s.b))
			req.Header.Set("X-Upstream-Host", s.h)
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s failed: %v %v", s.m, s.p, resp, err)
			}
			resp.Body.Close()
		}
		return env, broker, proxy
	}

	t.Run("missing_completion_identity_rejected_no_single_assignment_fallback", func(t *testing.T) {
		env, broker, proxy := setupWithAcquiredJob(t)
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{}`))
		req.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("empty completejob was not rejected (fallback still present?): %v %v", resp, err)
		}
		resp.Body.Close()
		if broker.AcceptedAssignments()[0].BrokerCompleteObserved {
			t.Fatal("empty completejob marked assignment complete")
		}
		if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakePending) {
			t.Fatalf("expected ErrIntakePending without exact completion, got %v", err)
		}
	})

	t.Run("mismatched_plan_id_conflicts", func(t *testing.T) {
		env, broker, proxy := setupWithAcquiredJob(t)
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{"planId":"plan-WRONG"}`))
		req.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("mismatched planId was not rejected: %v %v", resp, err)
		}
		resp.Body.Close()
		if broker.State() != BrokerStateConflictHeld {
			t.Fatalf("expected conflict_held, got %q", broker.State())
		}
		if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("expected ErrIntakeConflict, got %v", err)
		}
	})

	t.Run("wrong_runner_id_in_completejob_conflicts", func(t *testing.T) {
		env, broker, proxy := setupWithAcquiredJob(t)
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{"planId":"plan-exact-1","runner_id":999}`))
		req.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("wrong runner_id completejob was not rejected: %v %v", resp, err)
		}
		resp.Body.Close()
		if broker.State() != BrokerStateConflictHeld {
			t.Fatalf("expected conflict_held, got %q", broker.State())
		}
		if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("expected ErrIntakeConflict, got %v", err)
		}
	})
}

func TestBrokerPersistenceErrorFailsClosedWithoutMutatingMemory(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/message"):
			_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-persist-1"}`))
		case strings.HasSuffix(r.URL.Path, "/acquirejob"):
			_, _ = w.Write([]byte(`{"plan":{"planId":"plan-persist-1"},"jobId":"job-guid-p1","variables":{"github.repository_id":30,"github.workflow_id":40,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
		case strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	var failWrites atomic.Bool
	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		MediationCA:     env.mediationCA,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return strings.Repeat("7", 64), nil },
		writeState: func(dir *os.File, st brokerJournalState) error {
			if failWrites.Load() {
				return ErrIntakeAuthorityUnavailable
			}
			return writeBrokerState(dir, st)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	proxy := httptest.NewServer(broker.ProxyHandler())
	defer proxy.Close()

	for _, s := range []struct{ m, p, h, b string }{
		{http.MethodGet, "/message", "broker.actions.githubusercontent.com", ""},
		{http.MethodPost, "/run/acquirejob", "pipelines.actions.githubusercontent.com", `{"jobMessageId":"req-persist-1"}`},
	} {
		req, _ := http.NewRequest(s.m, proxy.URL+s.p, strings.NewReader(s.b))
		req.Header.Set("X-Upstream-Host", s.h)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s failed: %v %v", s.m, s.p, resp, err)
		}
		resp.Body.Close()
	}

	// 1. Fail disk commit on completejob -> returns 500 AND memory MUST remain uncommitted!
	failWrites.Store(true)
	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{"planId":"plan-persist-1"}`))
	req.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on completion persistence error, got %v %v", resp, err)
	}
	resp.Body.Close()
	if broker.AcceptedAssignments()[0].BrokerCompleteObserved || broker.AcceptedAssignments()[0].CompletionCommitted {
		t.Fatal("failed completion write mutated in-memory committed state")
	}

	// 2. Allow completion commit, then fail disk commit on final SETTLED write ->
	// CloseAndSettle MUST fail AND VerifyClosed MUST NOT issue a receipt from memory!
	failWrites.Store(false)
	req2, _ := http.NewRequest(http.MethodPost, proxy.URL+"/run/completejob", strings.NewReader(`{"planId":"plan-persist-1"}`))
	req2.Header.Set("X-Upstream-Host", "pipelines.actions.githubusercontent.com")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("retry completejob failed: %v %v", resp2, err)
	}
	resp2.Body.Close()

	// Seal first cleanly, then inject failure specifically on final SETTLED write.
	var failSettledWrite atomic.Bool
	broker.writeState = func(dir *os.File, st brokerJournalState) error {
		if failSettledWrite.Load() && st.State == BrokerStateSettled {
			return ErrIntakeAuthorityUnavailable
		}
		return writeBrokerState(dir, st)
	}
	failSettledWrite.Store(true)
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: strings.Repeat("7", 64),
		Challenge:             strings.Repeat("a", 64),
	}); !errors.Is(err, ErrIntakeAuthorityUnavailable) {
		t.Fatalf("expected ErrIntakeAuthorityUnavailable on settled write error, got %v", err)
	}
	if broker.State() == BrokerStateSettled {
		t.Fatal("failed settled write mutated in-memory broker state to settled")
	}
	if _, err := broker.VerifyClosed(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: strings.Repeat("7", 64),
		Challenge:             strings.Repeat("b", 64),
	}); !errors.Is(err, ErrIntakePending) {
		t.Fatalf("VerifyClosed issued receipt despite failed settled write: %v", err)
	}
}

func TestBrokerLaneSeparationAndWorkflowPinning(t *testing.T) {
	ctx := t.Context()

	// 1. Arbitrary shared-CI lane MUST be refused at provisioning with ErrCredentialIsolationRequired!
	envShared := newBrokerTestEnv(t)
	envShared.enrollment.WorkflowLane = protectedboot.WorkflowLaneSharedCI
	if _, err := ProvisionBroker(ctx, envShared.stateDir, envShared.anchorPath, envShared.binding, envShared.enrollment); !errors.Is(err, protectedboot.ErrCredentialIsolationRequired) {
		t.Fatalf("shared CI lane was not refused: %v", err)
	}

	// 2. Disallowed WorkflowID MUST be rejected by CloseAndSettle!
	env := newBrokerTestEnv(t)
	env.enrollment.AllowedWorkflowIDs = []int64{40}
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}
	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:    env.enrollment,
		StateDir:      env.stateDir,
		AnchorPath:    env.anchorPath,
		AnchorBinding: env.binding,
		PinnedHead:    env.enrollment.InitialHead,
		Signer:        env.signer,
		MediationCA:   env.mediationCA,
		VerifyJob:     func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	wrongWF := env.target
	wrongWF.Job.Attempt.WorkflowID = 99999
	if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{Target: wrongWF, Challenge: strings.Repeat("a", 64)}); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("disallowed workflow ID was not rejected: %v", err)
	}

	// 3. Deprecated / unknown runner releases MUST be refused with ErrUnapprovedRunnerRelease!
	for _, badVer := range []string{"2.321.0", "2.399.0", ""} {
		envBad := newBrokerTestEnv(t)
		envBad.enrollment.RunnerRelease = badVer
		envBad.enrollment.ProtocolProfile = protectedboot.PinnedRunnerProtocolProfilePrefix + badVer
		if _, err := ProvisionBroker(ctx, envBad.stateDir, envBad.anchorPath, envBad.binding, envBad.enrollment); !errors.Is(err, protectedboot.ErrUnapprovedRunnerRelease) {
			t.Fatalf("unapproved runner release %q was not refused: %v", badVer, err)
		}
	}
	envBadSHA := newBrokerTestEnv(t)
	envBadSHA.enrollment.RunnerArchiveSHA256 = strings.Repeat("9", 64)
	if _, err := ProvisionBroker(ctx, envBadSHA.stateDir, envBadSHA.anchorPath, envBadSHA.binding, envBadSHA.enrollment); !errors.Is(err, protectedboot.ErrUnapprovedRunnerRelease) {
		t.Fatalf("wrong archive SHA256 was not refused: %v", err)
	}
}

func TestBrokerExactV23382WireProtocolAndVersionEnforcement(t *testing.T) {
	ctx := t.Context()
	env := newBrokerTestEnv(t)
	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/session":
			_, _ = w.Write([]byte(`{"sessionId":"11111111-1111-4111-8111-111111111111"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/message":
			// Exact v2.338.2 TaskAgentMessage wrapping JSON-stringified RunnerJobRequestRef
			_, _ = w.Write([]byte(`{"messageId":7,"messageType":"RunnerJobRequest","body":"{\"id\":\"msg-id-338\",\"runner_request_id\":\"req-338\",\"should_acknowledge\":true,\"run_service_url\":\"https://pipelines.actions.githubusercontent.com/run\"}"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/acknowledge":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/acquirejob"):
			// Exact v2.338.2 AgentJobRequestMessage with .NET VariableValue {"value":"...","isSecret":false}
			_, _ = w.Write([]byte(`{
				"messageType": "PipelineAgentJobRequest",
				"plan": {"planId": "22222222-2222-4222-8222-222222222222"},
				"jobId": "33333333-3333-4333-8333-333333333333",
				"variables": {
					"system.github.repository_id": {"value": "30", "isSecret": false},
					"system.github.workflow_id": {"value": "40", "isSecret": false},
					"system.github.run_id": {"value": "50", "isSecret": false},
					"system.github.run_attempt": {"value": "2", "isSecret": false},
					"system.github.check_run_id": {"value": "60", "isSecret": false}
				}
			}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/renewjob"):
			_, _ = w.Write([]byte(`{"planId":"22222222-2222-4222-8222-222222222222","jobId":"33333333-3333-4333-8333-333333333333"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/completejob"):
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/session":
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	localSHA := strings.Repeat("7", 64)
	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:      env.enrollment,
		StateDir:        env.stateDir,
		AnchorPath:      env.anchorPath,
		AnchorBinding:   env.binding,
		PinnedHead:      env.enrollment.InitialHead,
		Signer:          env.signer,
		MediationCA:     env.mediationCA,
		Upstream:        upstream.Client().Transport,
		UpstreamBaseURL: upstream.URL,
		VerifyJob:       func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		LocalObserver:   func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	proxySrv := httptest.NewServer(broker.ProxyHandler())
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	brokerCAPool := x509.NewCertPool()
	brokerCAPool.AppendCertsFromPEM(env.mediationCA.CertPEM())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: brokerCAPool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 10 * time.Second,
	}

	call := func(method, rawURL, body string, wantCode int) {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, rawURL, err)
		}
		resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s returned %d, want %d", method, rawURL, resp.StatusCode, wantCode)
		}
	}

	// Old runner version on POST /session -> 403!
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/session",
		`{"agent":{"id":123,"name":"runner-original","version":"2.321.0"},"brokerSession":true}`, http.StatusForbidden)
	// Exact pinned 2.338.2 on POST /session -> 200!
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/session",
		`{"agent":{"id":123,"name":"runner-original","version":"2.338.2"},"brokerSession":true}`, http.StatusOK)

	// Old runnerVersion query param on GET /message -> 403!
	call(http.MethodGet, "https://broker.actions.githubusercontent.com/message?sessionId=11111111-1111-4111-8111-111111111111&status=Online&runnerVersion=2.321.0&os=Linux&architecture=X64&disableUpdate=true",
		"", http.StatusForbidden)
	// Exact pinned 2.338.2 on GET /message -> 200!
	call(http.MethodGet, "https://broker.actions.githubusercontent.com/message?sessionId=11111111-1111-4111-8111-111111111111&status=Online&runnerVersion=2.338.2&os=Linux&architecture=X64&disableUpdate=true",
		"", http.StatusOK)

	// POST /acknowledge with wrong version or wrong runnerRequestId -> 403!
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/acknowledge?sessionId=11111111-1111-4111-8111-111111111111&runnerVersion=2.321.0",
		`{"runnerRequestId":"req-338"}`, http.StatusForbidden)
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/acknowledge?sessionId=11111111-1111-4111-8111-111111111111&runnerVersion=2.338.2",
		`{"runnerRequestId":"req-WRONG"}`, http.StatusForbidden)
	// Exact matching POST /acknowledge -> 200!
	call(http.MethodPost, "https://broker.actions.githubusercontent.com/acknowledge?sessionId=11111111-1111-4111-8111-111111111111&runnerVersion=2.338.2",
		`{"runnerRequestId":"req-338"}`, http.StatusOK)

	// POST /acquirejob using RunnerJobRequestRef.id ("msg-id-338") -> 200!
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/acquirejob",
		`{"jobMessageId":"msg-id-338","runnerOS":"Linux"}`, http.StatusOK)

	// POST /renewjob: mismatched planId -> 403, matching planId/jobId -> 200!
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/renewjob",
		`{"planId":"99999999-9999-4999-8999-999999999999","jobId":"33333333-3333-4333-8333-333333333333"}`, http.StatusForbidden)
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/renewjob",
		`{"planId":"22222222-2222-4222-8222-222222222222","jobId":"33333333-3333-4333-8333-333333333333"}`, http.StatusOK)

	// POST /completejob (exact CompleteJobRequest) + DELETE /session -> 200!
	call(http.MethodPost, "https://pipelines.actions.githubusercontent.com/run/completejob",
		`{"planId":"22222222-2222-4222-8222-222222222222","jobId":"33333333-3333-4333-8333-333333333333","conclusion":0}`, http.StatusOK)
	call(http.MethodDelete, "https://broker.actions.githubusercontent.com/session?sessionId=11111111-1111-4111-8111-111111111111",
		"", http.StatusOK)

	envReceipt, err := broker.CloseAndSettle(ctx, AuthorityRequest{
		Target:                env.target,
		LocalSettlementSHA256: localSHA,
		Challenge:             strings.Repeat("e", 64),
	})
	if err != nil {
		t.Fatalf("CloseAndSettle after v2.338.2 wire flow failed: %v", err)
	}
	raw, _ := json.Marshal(envReceipt)
	if _, err := VerifyDirIntakeFence(raw, env.pub, env.target, localSHA, strings.Repeat("e", 64), time.Now().UTC()); err != nil {
		t.Fatalf("VerifyDirIntakeFence failed for v2.338.2 flow: %v", err)
	}
}

func TestBrokerContinuousEgressEnforcementAndRestartHold(t *testing.T) {
	ctx := t.Context()
	spec := MediatedEgressSpec{
		TableName:      "garm_dir_egress_cont_broker",
		GuestInterface: "veth_dir_cont",
		GuestIP:        "10.200.4.2",
		HostTransitIP:  "10.200.4.1",
		BrokerPort:     9448,
	}
	nftHealthy, err := makeNFTJSONWithHandles(spec, 40)
	if err != nil {
		t.Fatal(err)
	}
	contSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, ed25519.SeedSize))
	contPub := contSigner.Public().(ed25519.PublicKey)

	newUpstream := func(t *testing.T) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/message"):
				_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-cont-1"}`))
			case strings.HasSuffix(r.URL.Path, "/acquirejob"):
				_, _ = w.Write([]byte(`{"plan":{"planId":"plan-cont-1"},"jobId":"job-cont-1","variables":{"github.repository_id":30,"github.workflow_id":40,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
			case strings.HasSuffix(r.URL.Path, "/completejob"):
				_, _ = w.Write([]byte(`{"ok":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("loss_and_restoration_permanently_holds_settlement", func(t *testing.T) {
		env := newBrokerTestEnv(t)
		env.enrollment.NoDirectPathEgress = &spec
		env.enrollment.RequireContinuity = true
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		var dropped atomic.Bool
		witness, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: env.target.Original.PreStart.Allocation,
			RunnerID:   env.target.RunnerID,
			RunnerName: env.target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     contSigner,
			MaxGap:     5 * time.Second,
			Reader: func(context.Context, string) ([]byte, error) {
				if dropped.Load() {
					return nil, errors.New("nft table deleted")
				}
				return nftHealthy, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := witness.Check(ctx); err != nil {
			t.Fatal(err)
		}
		upstream := newUpstream(t)
		localSHA := strings.Repeat("7", 64)
		broker, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          env.enrollment.InitialHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			UpstreamBaseURL:     upstream.URL,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			LocalObserver:       func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Close()

		proxy := httptest.NewServer(broker.ProxyHandler())
		defer proxy.Close()
		for _, s := range []struct{ m, p, h, b string }{
			{http.MethodGet, "/message", "broker.actions.githubusercontent.com", ""},
			{http.MethodPost, "/run/acquirejob", "pipelines.actions.githubusercontent.com", `{"jobMessageId":"req-cont-1"}`},
			{http.MethodPost, "/run/completejob", "pipelines.actions.githubusercontent.com", `{"planId":"plan-cont-1","jobId":"job-cont-1"}`},
		} {
			req, _ := http.NewRequest(s.m, proxy.URL+s.p, strings.NewReader(s.b))
			req.Header.Set("X-Upstream-Host", s.h)
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s failed: %v %v", s.m, s.p, resp, err)
			}
			resp.Body.Close()
		}

		// Simulate transient firewall loss followed by restoration!
		dropped.Store(true)
		if err := witness.Check(ctx); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("expected ErrContinuityBroken during drop, got %v", err)
		}
		dropped.Store(false) // Restored healthy nftables!

		// Settlement MUST STILL FAIL PERMANENTLY because of the past gap!
		if _, err := broker.CloseAndSettle(ctx, AuthorityRequest{
			Target:                env.target,
			LocalSettlementSHA256: localSHA,
			Challenge:             strings.Repeat("a", 64),
		}); !errors.Is(err, ErrContinuityBroken) || !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("expected ErrIntakeConflict+ErrContinuityBroken after firewall loss+restoration, got %v", err)
		}
		if broker.State() != BrokerStateAmbiguousHeld {
			t.Fatalf("expected ambiguous_held after continuity break, got %q", broker.State())
		}
	})

	t.Run("broker_restart_while_active_permanently_holds", func(t *testing.T) {
		env := newBrokerTestEnv(t)
		env.enrollment.NoDirectPathEgress = &spec
		env.enrollment.RequireContinuity = true
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		witness, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: env.target.Original.PreStart.Allocation,
			RunnerID:   env.target.RunnerID,
			RunnerName: env.target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     contSigner,
			MaxGap:     5 * time.Second,
			Reader:     func(context.Context, string) ([]byte, error) { return nftHealthy, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := witness.Check(ctx); err != nil {
			t.Fatal(err)
		}
		upstream := newUpstream(t)
		localSHA := strings.Repeat("7", 64)
		cfg := BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          env.enrollment.InitialHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			UpstreamBaseURL:     upstream.URL,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			LocalObserver:       func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		}
		b1, err := OpenBroker(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Close and restart broker while active (open, before settlement)!
		if err := b1.Close(); err != nil {
			t.Fatal(err)
		}
		b2, err := OpenBroker(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer b2.Close()
		if b2.State() != BrokerStateAmbiguousHeld {
			t.Fatalf("expected active broker restart with RequireContinuity to lock ambiguous_held, got %q", b2.State())
		}
		if _, err := b2.CloseAndSettle(ctx, AuthorityRequest{
			Target:                env.target,
			LocalSettlementSHA256: localSHA,
			Challenge:             strings.Repeat("b", 64),
		}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("expected ErrIntakeConflict after active restart, got %v", err)
		}
	})
}

func TestBrokerCrashRecoverableTwoPhaseSettlement(t *testing.T) {
	ctx := t.Context()
	spec := MediatedEgressSpec{
		TableName:      "garm_dir_egress_crash",
		GuestInterface: "veth_dir_crash",
		GuestIP:        "10.200.5.2",
		HostTransitIP:  "10.200.5.1",
		BrokerPort:     9448,
	}
	nftHealthy, err := makeNFTJSONWithHandles(spec, 60)
	if err != nil {
		t.Fatal(err)
	}
	contSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	contPub := contSigner.Public().(ed25519.PublicKey)

	setupCompleted := func(t *testing.T, afterPending, afterAnchor func() error) (*brokerTestEnv, *Broker, *EgressContinuityWitness, string) {
		t.Helper()
		env := newBrokerTestEnv(t)
		env.enrollment.NoDirectPathEgress = &spec
		env.enrollment.RequireContinuity = true
		if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
			t.Fatal(err)
		}
		witness, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
			Allocation: env.target.Original.PreStart.Allocation,
			RunnerID:   env.target.RunnerID,
			RunnerName: env.target.Original.PreStart.NativeName,
			Spec:       spec,
			Signer:     contSigner,
			MaxGap:     10 * time.Second,
			Reader:     func(context.Context, string) ([]byte, error) { return nftHealthy, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := witness.Check(ctx); err != nil {
			t.Fatal(err)
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/message"):
				_, _ = w.Write([]byte(`{"messageType":"RunnerJobRequest","runner_request_id":"req-crash-1"}`))
			case strings.HasSuffix(r.URL.Path, "/acquirejob"):
				_, _ = w.Write([]byte(`{"plan":{"planId":"plan-crash-1"},"jobId":"job-crash-1","variables":{"github.repository_id":30,"github.workflow_id":40,"github.run_id":50,"github.run_attempt":2,"github_job_id":60}}`))
			case strings.HasSuffix(r.URL.Path, "/completejob"):
				_, _ = w.Write([]byte(`{"ok":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(upstream.Close)
		localSHA := strings.Repeat("7", 64)
		broker, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          env.enrollment.InitialHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			UpstreamBaseURL:     upstream.URL,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			LocalObserver:       func(context.Context, nativeidentity.DirPreStart) (string, error) { return localSHA, nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
			afterPendingPersist: afterPending,
			afterAnchorCommit:   afterAnchor,
		})
		if err != nil {
			t.Fatal(err)
		}
		proxy := httptest.NewServer(broker.ProxyHandler())
		defer proxy.Close()
		for _, s := range []struct{ m, p, h, b string }{
			{http.MethodGet, "/message", "broker.actions.githubusercontent.com", ""},
			{http.MethodPost, "/run/acquirejob", "pipelines.actions.githubusercontent.com", `{"jobMessageId":"req-crash-1"}`},
			{http.MethodPost, "/run/completejob", "pipelines.actions.githubusercontent.com", `{"planId":"plan-crash-1","jobId":"job-crash-1"}`},
		} {
			req, _ := http.NewRequest(s.m, proxy.URL+s.p, strings.NewReader(s.b))
			req.Header.Set("X-Upstream-Host", s.h)
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s failed: %v %v", s.m, s.p, resp, err)
			}
			resp.Body.Close()
		}
		return env, broker, witness, localSHA
	}

	t.Run("crash_between_anchor_commit_and_settled_write_reconciles_deterministically", func(t *testing.T) {
		env, b1, witness, localSHA := setupCompleted(t, nil, func() error {
			return errors.New("simulated crash right after anchor.Commit before writing SETTLED")
		})
		if _, err := b1.CloseAndSettle(ctx, AuthorityRequest{
			Target:                env.target,
			LocalSettlementSHA256: localSHA,
			Challenge:             strings.Repeat("1", 64),
		}); !errors.Is(err, ErrIntakeAuthorityUnavailable) {
			t.Fatalf("expected simulated crash error, got %v", err)
		}
		if b1.State() != BrokerStateSettling {
			t.Fatalf("expected state settling before crash recovery, got %q", b1.State())
		}
		_ = b1.Close()

		// Inspect independent anchor: it MUST already be at Epoch 2 (never reset!).
		stName, curHead, err := PreflightBroker(ctx, env.stateDir, env.anchorPath, env.binding, writeranchor.Head{})
		if err != nil || stName != BrokerStateSettling || curHead.Epoch != env.enrollment.InitialHead.Epoch+1 {
			t.Fatalf("unexpected preflight state after crash between commits: state=%q head=%+v err=%v", stName, curHead, err)
		}

		// Stale Epoch-1 PinnedHead (rollback attempt) MUST be rejected!
		if _, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          env.enrollment.InitialHead, // stale Epoch 1!
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		}); !errors.Is(err, ErrIntakeConflict) {
			t.Fatalf("stale Epoch-1 head was not rejected after anchor advanced: %v", err)
		}

		// Reopening with current Epoch-2 head deterministically promotes SETTLING -> SETTLED!
		b2, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          curHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		})
		if err != nil {
			t.Fatalf("OpenBroker failed to reconcile crash between commits: %v", err)
		}
		if b2.State() != BrokerStateSettled {
			t.Fatalf("expected promoted state settled, got %q", b2.State())
		}
		// Exact readback via VerifyClosed and lost-ACK retry via CloseAndSettle return identical FenceID!
		env1, err := b2.VerifyClosed(ctx, AuthorityRequest{Target: env.target, LocalSettlementSHA256: localSHA, Challenge: strings.Repeat("2", 64)})
		if err != nil {
			t.Fatalf("VerifyClosed after crash recovery failed: %v", err)
		}
		env2, err := b2.CloseAndSettle(ctx, AuthorityRequest{Target: env.target, LocalSettlementSHA256: localSHA, Challenge: strings.Repeat("3", 64)})
		if err != nil || env1.Statement.FenceID != env2.Statement.FenceID {
			t.Fatalf("CloseAndSettle lost-ACK readback mismatch: err=%v f1=%q f2=%q", err, env1.Statement.FenceID, env2.Statement.FenceID)
		}
		_ = b2.Close()

		// Ordinary restart after settlement also recovers exact FenceID cleanly!
		b3, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          curHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		})
		if err != nil {
			t.Fatalf("ordinary restart after settlement failed: %v", err)
		}
		defer b3.Close()
		env3, err := b3.VerifyClosed(ctx, AuthorityRequest{Target: env.target, LocalSettlementSHA256: localSHA, Challenge: strings.Repeat("4", 64)})
		if err != nil || env3.Statement.FenceID != env1.Statement.FenceID {
			t.Fatalf("ordinary restart fence mismatch: err=%v got=%q want=%q", err, env3.Statement.FenceID, env1.Statement.FenceID)
		}
	})

	t.Run("crash_between_pending_persist_and_anchor_commit_completes_deterministically", func(t *testing.T) {
		env, b1, witness, localSHA := setupCompleted(t, func() error {
			return errors.New("simulated crash right after SETTLING persist before anchor.Prepare")
		}, nil)
		if _, err := b1.CloseAndSettle(ctx, AuthorityRequest{
			Target:                env.target,
			LocalSettlementSHA256: localSHA,
			Challenge:             strings.Repeat("5", 64),
		}); !errors.Is(err, ErrIntakeAuthorityUnavailable) {
			t.Fatalf("expected simulated pre-anchor crash error, got %v", err)
		}
		_ = b1.Close()

		// Anchor MUST still be at Epoch 1; state.json MUST be SETTLING!
		stName, curHead, err := PreflightBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment.InitialHead)
		if err != nil || stName != BrokerStateSettling || curHead != env.enrollment.InitialHead {
			t.Fatalf("unexpected state after pre-anchor crash: state=%q head=%+v err=%v", stName, curHead, err)
		}

		// Reopen at Epoch 1 and retry CloseAndSettle -> deterministically advances anchor to Epoch 2 and settles!
		b2, err := OpenBroker(ctx, BrokerConfig{
			Enrollment:          env.enrollment,
			StateDir:            env.stateDir,
			AnchorPath:          env.anchorPath,
			AnchorBinding:       env.binding,
			PinnedHead:          env.enrollment.InitialHead,
			Signer:              env.signer,
			MediationCA:         env.mediationCA,
			VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
			Continuity:          witness.Attest,
			ContinuityPublicKey: contPub,
		})
		if err != nil {
			t.Fatalf("OpenBroker after pre-anchor crash failed: %v", err)
		}
		defer b2.Close()
		rec, err := b2.CloseAndSettle(ctx, AuthorityRequest{
			Target:                env.target,
			LocalSettlementSHA256: localSHA,
			Challenge:             strings.Repeat("6", 64),
		})
		if err != nil {
			t.Fatalf("deterministic retry after pre-anchor crash failed: %v", err)
		}
		raw, _ := json.Marshal(rec)
		if _, err := VerifyDirIntakeFence(raw, env.pub, env.target, localSHA, strings.Repeat("6", 64), time.Now().UTC()); err != nil {
			t.Fatalf("recovered fence failed verification: %v", err)
		}
	})
}

func TestBrokerDynamicCommissioningLostACKAndConflict(t *testing.T) {
	ctx := t.Context()
	spec := MediatedEgressSpec{
		TableName:      "garm_dir_egress_comm",
		GuestInterface: "veth_dir_comm",
		GuestIP:        "10.200.6.2",
		HostTransitIP:  "10.200.6.1",
		BrokerPort:     9448,
	}
	nftHealthy, err := makeNFTJSONWithHandles(spec, 80)
	if err != nil {
		t.Fatal(err)
	}
	contSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{43}, ed25519.SeedSize))
	contPub := contSigner.Public().(ed25519.PublicKey)

	env := newBrokerTestEnv(t)
	env.enrollment.RunnerID = 0
	env.enrollment.RunnerName = ""
	env.enrollment.AllowDynamicCommission = true
	env.enrollment.NoDirectPathEgress = &spec
	env.enrollment.RequireContinuity = true

	if _, err := ProvisionBroker(ctx, env.stateDir, env.anchorPath, env.binding, env.enrollment); err != nil {
		t.Fatal(err)
	}
	witness, err := NewEgressContinuityWitness(ContinuityWitnessConfig{
		Allocation: env.target.Original.PreStart.Allocation,
		Spec:       spec,
		Signer:     contSigner,
		MaxGap:     10 * time.Second,
		Reader:     func(context.Context, string) ([]byte, error) { return nftHealthy, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := witness.Check(ctx); err != nil {
		t.Fatal(err)
	}
	broker, err := OpenBroker(ctx, BrokerConfig{
		Enrollment:          env.enrollment,
		StateDir:            env.stateDir,
		AnchorPath:          env.anchorPath,
		AnchorBinding:       env.binding,
		PinnedHead:          env.enrollment.InitialHead,
		Signer:              env.signer,
		MediationCA:         env.mediationCA,
		VerifyJob:           func(context.Context, admission.GuardedDirDrainTarget) error { return nil },
		Continuity:          witness.Attest,
		ContinuityBind:      witness.BindRunner,
		ContinuityPublicKey: contPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	if broker.State() != BrokerStateUncommissioned {
		t.Fatalf("expected initial dynamic broker state uncommissioned, got %q", broker.State())
	}
	// Proxy MUST refuse traffic before commissioning!
	proxy := httptest.NewServer(broker.ProxyHandler())
	defer proxy.Close()
	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/message", nil)
	req.Header.Set("X-Upstream-Host", "broker.actions.githubusercontent.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("uncommissioned broker allowed proxy traffic: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	creq := CommissionRequest{
		Allocation:         env.target.Original.PreStart.Allocation,
		RunnerID:           env.target.RunnerID,
		RunnerName:         env.target.Original.PreStart.NativeName,
		OwnerIncarnation:   env.target.Original.PreStart.Allocation.OwnerIncarnation,
		OwnerScopeSHA256:   env.target.Original.PreStart.Allocation.OwnerScopeSHA256,
		WriterGeneration:   7,
		RequestKey:         env.target.Original.PreStart.Allocation.RequestKey,
		RunnerRelease:      protectedboot.PinnedRunnerRelease,
		RunnerArch:         env.enrollment.RunnerArch,
		WorkflowLane:       protectedboot.WorkflowLaneControlledTest,
		AllowedWorkflowIDs: []int64{40},
	}
	rcpt1, err := broker.Commission(ctx, creq)
	if err != nil {
		t.Fatalf("Commission failed: %v", err)
	}
	if err := VerifyCommissionReceipt(rcpt1, env.pub, creq); err != nil {
		t.Fatalf("VerifyCommissionReceipt failed: %v", err)
	}
	if broker.State() != BrokerStateOpen {
		t.Fatalf("expected state open after Commission, got %q", broker.State())
	}

	// Lost-ACK replay with exact same CommissionRequest succeeds idempotently!
	rcpt2, err := broker.Commission(ctx, creq)
	if err != nil || rcpt2.SignatureHex != rcpt1.SignatureHex {
		t.Fatalf("idempotent Commission replay failed: err=%v sig1=%q sig2=%q", err, rcpt1.SignatureHex, rcpt2.SignatureHex)
	}
	rcptRead, err := broker.ReadCommission(ctx, creq)
	if err != nil || rcptRead.SignatureHex != rcpt1.SignatureHex {
		t.Fatalf("ReadCommission failed: err=%v", err)
	}

	// Conflicting replacement runner ID MUST be rejected!
	conflictReq := creq
	conflictReq.RunnerID = 999
	if _, err := broker.Commission(ctx, conflictReq); !errors.Is(err, ErrIntakeConflict) {
		t.Fatalf("conflicting runner ID Commission was not rejected: %v", err)
	}
}
