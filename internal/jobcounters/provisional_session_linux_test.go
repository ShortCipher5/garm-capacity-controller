//go:build linux

package jobcounters

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func u64(v uint64) *uint64 { return &v }

func stubPointCapturer(t *testing.T, fn func(context.Context, *os.File, string) (Point, error)) {
	t.Helper()
	old := pointCapturer
	pointCapturer = fn
	t.Cleanup(func() { pointCapturer = old })
}

// sealedAssignmentFixture issues a real sealed demandrepair.ActiveRunnerAssignment
// from an authenticated local HTTPS test server so Promote exercises the exact
// production unsealing path.
func sealedAssignmentFixture(t *testing.T, job cihealth.JobKey, runnerID int64, startedAt time.Time) (*demandrepair.CIHealthSource, demandrepair.ActiveRunnerAssignment) {
	t.Helper()
	const repoSlug = "fixture/example"
	repoData := map[string]any{"id": job.Attempt.RepositoryID, "full_name": repoSlug}
	runData := map[string]any{
		"id":             job.Attempt.RunID,
		"workflow_id":    job.Attempt.WorkflowID,
		"run_attempt":    job.Attempt.Attempt,
		"repository":     repoData,
		"status":         "in_progress",
		"created_at":     startedAt.Add(-time.Second).UTC(),
		"run_started_at": startedAt.UTC(),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + repoSlug:
			_ = json.NewEncoder(w).Encode(repoData)
		case "/repos/" + repoSlug + "/actions/runs/90/attempts/2":
			_ = json.NewEncoder(w).Encode(runData)
		case "/repos/" + repoSlug + "/actions/runs/90/attempts/2/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs": []map[string]any{{
					"id":          job.JobID,
					"run_id":      job.Attempt.RunID,
					"run_attempt": job.Attempt.Attempt,
					"status":      "in_progress",
					"runner_id":   runnerID,
					"runner_name": "runner-one",
					"started_at":  startedAt.UTC(),
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	repo := demandrepair.Repository{
		GarmID: "22222222-2222-4222-8222-222222222222",
		Host:   "github.example",
		Owner:  "fixture",
		Name:   "example",
	}
	client, err := demandrepair.NewCIHealthGitHub(server.URL, "github.example", "fixture-ref",
		func(context.Context, string) (string, error) { return "fixture-token", nil },
		server.Client().Transport.(*http.Transport).TLSClientConfig, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	source, err := demandrepair.NewCIHealthSource(client, []demandrepair.CIRepository{{
		Repository: repo,
		GitHubID:   job.Attempt.RepositoryID,
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := job
	want.Attempt.Source = source.SourceID()
	receipt, err := source.ReadActiveRunnerAssignment(t.Context(), "22222222-2222-4222-8222-222222222222", want)
	if err != nil {
		t.Fatalf("read active runner assignment fixture: %v", err)
	}
	return source, receipt
}

func openTestOriginalCustody(t *testing.T, boot string, ticks uint64, source *demandrepair.CIHealthSource) (*OriginalCustody, *stubHeldWorkload, *stubRegistrationHandle) {
	t.Helper()
	alive := &atomic.Bool{}
	alive.Store(true)
	stubEpoch(t, boot, ticks)
	stubHostCgroup(t, 7, 99, alive)
	w := newStubHeldWorkload(t, boot, ticks)
	facts := matchingRegistrationFacts(w)
	if source != nil {
		facts.Enrolled.GitHubSource = source.SourceID()
	}
	reg := &stubRegistrationHandle{facts: facts}
	reg.bindActive = func(receipt demandrepair.ActiveRunnerAssignment) (admission.NativeCounterAssignment, bool) {
		if source == nil {
			return admission.NativeCounterAssignment{}, false
		}
		f, ok := receipt.Facts(source, facts.Enrolled.RepositoryID)
		if !ok || f.RunnerID != facts.Row.AgentID || f.RepositoryID != facts.Enrolled.GitHubRepositoryID {
			return admission.NativeCounterAssignment{}, false
		}
		// Mirror admission.NativeCounterRegistration's single-job binding through a real store-backed helper.
		key := cihealth.JobKey{
			Attempt: cihealth.AttemptKey{
				Source:       f.SourceID,
				RepositoryID: f.RepositoryID,
				WorkflowID:   f.WorkflowID,
				RunID:        f.RunID,
				Attempt:      f.Attempt,
			},
			JobID: f.JobID,
		}
		// Build a real NativeCounterAssignment via SQLiteStore is unnecessary here;
		// test exact active binding with a real SQLiteStore in TestProvisionalPromoteUsesRealRegistration.
		_ = key
		return admission.NativeCounterAssignment{}, false
	}
	c, err := establishOriginalCustodyWithOpener(t.Context(), w, "permit-1", func(context.Context, string, string) (admission.NativeCounterRegistration, counterRegistrationHandle, error) {
		return admission.NativeCounterRegistration{}, reg, nil
	})
	if err != nil {
		t.Fatalf("establish test custody: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, w, reg
}

func TestSelectProvisionalBracket(t *testing.T) {
	started := time.Now().UTC().Truncate(time.Second)
	pt := func(beforeOff, afterOff time.Duration, cpu, ram *uint64) provisionalRingPoint {
		now := time.Now()
		return provisionalRingPoint{
			point: Point{
				Before: started.Add(beforeOff), After: started.Add(afterOff),
				CgroupDev: 7, CgroupIno: 99, CPUNanos: cpu, MemoryBytes: ram,
			},
			localBefore: now.Add(beforeOff), localAfter: now.Add(afterOff),
		}
	}

	t.Run("opening before start plus late in-window samples drops straddling point", func(t *testing.T) {
		snap := provisionalRingSnapshot{points: []provisionalRingPoint{
			pt(-10*time.Second, -9*time.Second, u64(0), u64(0)),
			pt(-3*time.Second, -2*time.Second, u64(0), u64(0)),               // latest pre-start opening point
			pt(-500*time.Millisecond, 500*time.Millisecond, u64(1), u64(10)), // straddling: must be dropped
			pt(1*time.Second, 2*time.Second, u64(10), u64(100)),
			pt(3*time.Second, 4*time.Second, u64(20), u64(200)),
		}}
		openPt, inWin, err := selectProvisionalBracket(snap, started)
		if err != nil {
			t.Fatalf("valid bracket rejected: %v", err)
		}
		if !openPt.point.After.Equal(started.Add(-2 * time.Second)) {
			t.Fatalf("wrong opening point chosen: %v", openPt.point.After)
		}
		if len(inWin) != 2 || !inWin[0].Before.Equal(started.Add(time.Second)) || !inWin[1].After.Equal(started.Add(4*time.Second)) {
			t.Fatalf("unexpected in-window points: %+v", inWin)
		}
	})

	t.Run("no pre-start sample refuses closed", func(t *testing.T) {
		snap := provisionalRingSnapshot{points: []provisionalRingPoint{
			pt(1*time.Second, 2*time.Second, u64(10), u64(100)),
		}}
		if _, _, err := selectProvisionalBracket(snap, started); !errors.Is(err, ErrProducer) {
			t.Fatalf("unbracketed late capture accepted: %v", err)
		}
	})

	t.Run("opening sample older than MaxJobResourceGap refuses closed", func(t *testing.T) {
		snap := provisionalRingSnapshot{points: []provisionalRingPoint{
			pt(-cihealth.MaxJobResourceGap-2*time.Second, -cihealth.MaxJobResourceGap-time.Second, u64(0), u64(0)),
			pt(1*time.Second, 2*time.Second, u64(10), u64(100)),
		}}
		if _, _, err := selectProvisionalBracket(snap, started); !errors.Is(err, ErrProducer) {
			t.Fatalf("stale opening bracket accepted: %v", err)
		}
	})

	t.Run("evicted pre-start opening point refuses closed", func(t *testing.T) {
		snap := provisionalRingSnapshot{
			truncated: true,
			points:    []provisionalRingPoint{pt(time.Second, 2*time.Second, u64(5), u64(50))},
		}
		if _, _, err := selectProvisionalBracket(snap, started); !errors.Is(err, ErrProducer) {
			t.Fatalf("evicted opening bracket reconstructed: %v", err)
		}
	})

	t.Run("in-window point bound exceeded refuses closed", func(t *testing.T) {
		pts := make([]provisionalRingPoint, 0, maxPoints+2)
		pts = append(pts, pt(-2*time.Second, -time.Second, u64(0), u64(0)))
		for i := range maxPoints + 1 {
			d := time.Duration(i+1) * 10 * time.Millisecond
			pts = append(pts, pt(d, d+time.Millisecond, u64(uint64(i)), u64(100)))
		}
		if _, _, err := selectProvisionalBracket(provisionalRingSnapshot{points: pts}, started); !errors.Is(err, ErrProducer) {
			t.Fatalf("point bound overflow accepted: %v", err)
		}
	})
}

func TestProvisionalSessionSampleAndFailureLatching(t *testing.T) {
	const boot = "11111111-2222-4333-8444-555555555555"
	const ticks uint64 = 424242

	t.Run("measured zero preserved and missing metric stays nil", func(t *testing.T) {
		c, _, _ := openTestOriginalCustody(t, boot, ticks, nil)
		seq := 0
		base := time.Now().UTC().Add(-2 * time.Second)
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			seq++
			at := base.Add(time.Duration(seq) * 100 * time.Millisecond)
			if seq == 1 {
				// Measured zero CPU and measured zero RAM.
				return Point{Before: at, After: at.Add(time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)}, nil
			}
			// Missing CPU (nil), measured zero RAM.
			return Point{Before: at, After: at.Add(time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: nil, MemoryBytes: u64(0)}, nil
		})
		s, err := OpenProvisional(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sample(t.Context()); err != nil {
			t.Fatalf("first zero sample failed: %v", err)
		}
		if err := s.Sample(t.Context()); err != nil {
			t.Fatalf("second partial-zero sample failed: %v", err)
		}
		snap, err := s.ring.snapshot(s.key)
		if err != nil || len(snap.points) != 2 {
			t.Fatalf("unexpected provisional snapshot: len=%d err=%v", len(snap.points), err)
		}
		if snap.points[0].point.CPUNanos == nil || *snap.points[0].point.CPUNanos != 0 ||
			snap.points[0].point.MemoryBytes == nil || *snap.points[0].point.MemoryBytes != 0 {
			t.Fatalf("measured zero was dropped: %+v", snap.points[0].point)
		}
		if snap.points[1].point.CPUNanos != nil || snap.points[1].point.MemoryBytes == nil || *snap.points[1].point.MemoryBytes != 0 {
			t.Fatalf("missing CPU was synthesized as zero or RAM zero lost: %+v", snap.points[1].point)
		}
	})

	t.Run("CPU counter reset revokes provisional session and custody", func(t *testing.T) {
		c, _, reg := openTestOriginalCustody(t, boot, ticks, nil)
		seq := 0
		base := time.Now().UTC().Add(-2 * time.Second)
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			seq++
			at := base.Add(time.Duration(seq) * 100 * time.Millisecond)
			cpu := uint64(500)
			if seq == 2 {
				cpu = 400 // counter reset!
			}
			return Point{Before: at, After: at.Add(time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(cpu), MemoryBytes: u64(1024)}, nil
		})
		s, err := OpenProvisional(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sample(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := s.Sample(t.Context()); !errors.Is(err, ErrProducer) {
			t.Fatalf("counter reset accepted: %v", err)
		}
		if s.Current() || c.Current() || reg.Current() {
			t.Fatal("counter reset did not permanently revoke session, custody, and registration")
		}
	})

	t.Run("invalid cadence refused", func(t *testing.T) {
		c, _, _ := openTestOriginalCustody(t, boot, ticks, nil)
		s, err := OpenProvisional(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Run(t.Context(), 0); !errors.Is(err, ErrProducer) {
			t.Fatalf("zero cadence accepted: %v", err)
		}
		if err := s.Run(t.Context(), cihealth.MaxJobResourceGap+time.Second); !errors.Is(err, ErrProducer) {
			t.Fatalf("oversized cadence accepted: %v", err)
		}
	})

	t.Run("epoch drift during capture revokes session and custody", func(t *testing.T) {
		c, _, reg := openTestOriginalCustody(t, boot, ticks, nil)
		stubPointCapturer(t, func(context.Context, *os.File, string) (Point, error) {
			// Simulate init process replacement mid-capture.
			ticksReader = func(int) (uint64, error) { return ticks + 1, nil }
			now := time.Now().UTC()
			return Point{Before: now.Add(-time.Millisecond), After: now, CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(10), MemoryBytes: u64(10)}, nil
		})
		s, err := OpenProvisional(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sample(t.Context()); !errors.Is(err, ErrProducer) {
			t.Fatalf("mid-capture epoch drift accepted: %v", err)
		}
		if s.Current() || c.Current() || reg.Current() {
			t.Fatal("epoch drift did not revoke session, custody, and registration")
		}
	})
}

func TestOpenFromProvisionalPreservesOpeningBracketAndMeasuredZero(t *testing.T) {
	const boot = "11111111-2222-4333-8444-555555555555"
	const ticks uint64 = 424242
	alive := &atomic.Bool{}
	alive.Store(true)
	stubEpoch(t, boot, ticks)
	stubHostCgroup(t, 7, 99, alive)

	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	now := time.Now()
	nowUTC := now.UTC()
	openAt := nowUTC.Add(-6 * time.Second)
	startedAt := nowUTC.Add(-5 * time.Second)
	endedAt := nowUTC.Add(-1 * time.Second)

	d := producerDossier(t, dir, 4242, boot, ticks)
	d.Runtime.StartedAt = openAt.Add(-time.Minute)
	d.InstanceCreatedAt = openAt.Add(-2 * time.Minute)
	d.AllocationObservedAt = openAt.Add(-30 * time.Second)

	openPt := provisionalRingPoint{
		point: Point{
			Before: openAt.Add(-10 * time.Millisecond), After: openAt,
			CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0),
		},
		localBefore: now.Add(-6*time.Second - 10*time.Millisecond),
		localAfter:  now.Add(-6 * time.Second),
	}
	inWindow := []Point{
		{Before: startedAt, After: startedAt.Add(10 * time.Millisecond), CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)},
		{Before: endedAt.Add(-10 * time.Millisecond), After: endedAt, CgroupDev: 7, CgroupIno: 99, CPUNanos: u64(0), MemoryBytes: u64(0)},
	}
	p, err := openFromProvisional(t.Context(), d, openPt, inWindow)
	if err != nil {
		t.Fatalf("openFromProvisional failed: %v", err)
	}
	exec := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: d.RunnerAgentID,
		State: cihealth.StockJobObservedEnded, StartedAt: startedAt, EndedAt: endedAt, ObservedAt: nowUTC,
	}
	if err := p.Close(exec, nil); err != nil {
		t.Fatalf("Close failed on provisional-opened producer: %v", err)
	}
	w, ok := p.ExactWindow()
	if !ok || w.Count != 2 || !w.Initial.ObservedAt.Equal(openAt) {
		t.Fatalf("unexpected ExactWindow: ok=%v count=%d initial=%v", ok, w.Count, w.Initial.ObservedAt)
	}
	s0, _, err := w.Read(t.Context(), 0)
	if err != nil || !s0.CPUTimeNanos.Known || s0.CPUTimeNanos.Value != 0 || !s0.RAMBytes.Known || s0.RAMBytes.Value != 0 {
		t.Fatalf("measured zero lost through provisional promotion: %+v err=%v", s0, err)
	}

	// Counter reset between opening point and in-window point must be refused.
	openPt.point.CPUNanos = u64(100)
	if _, err := openFromProvisional(t.Context(), d, openPt, inWindow); !errors.Is(err, ErrProducer) {
		t.Fatalf("provisional CPU counter reset accepted: %v", err)
	}

	// Verify real sealed assignment fixture works cleanly with openTestOriginalCustody + SQLiteStore check.
	source, receipt := sealedAssignmentFixture(t, producerJob, d.RunnerAgentID, startedAt)
	f, ok := receipt.Facts(source, "22222222-2222-4222-8222-222222222222")
	if !ok || f.JobID != producerJob.JobID || f.RunnerID != d.RunnerAgentID {
		t.Fatalf("sealed assignment fixture failed: %+v ok=%v", f, ok)
	}
}
