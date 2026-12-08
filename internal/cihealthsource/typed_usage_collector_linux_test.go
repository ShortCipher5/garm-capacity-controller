//go:build linux

package cihealthsource

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

func TestCollectorExportedCollectMeasuredZeroAndFailureMatrix(t *testing.T) {
	t.Run("measured zero CPU and RAM survive retention", func(t *testing.T) {
		start := time.Now().UTC().Add(-20 * time.Second).Truncate(time.Second)
		window := [2]time.Time{start, start.Add(6 * time.Second)}
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, []uint64{0, 0, 0}, []uint64{0, 0, 0})
		c := env.collector(stub)
		if reason := c.Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionNone {
			t.Fatalf("measured zero collection refused: %q", reason)
		}
		got, found, err := env.store.Read(t.Context(), env.job)
		if err != nil || !found || got.Evidence.State != cihealth.VerifiedUsageVerified || got.Evidence.Measured == nil {
			t.Fatalf("measured zero record not retained: %+v found=%v err=%v", got, found, err)
		}
		m := got.Evidence.Measured
		if m.CPU == nil || m.CPU.AverageMilliCPU != "0" || m.CPU.PeakMilliCPU != "0" || !m.CPU.Complete {
			t.Fatalf("measured zero CPU lost: %+v", m.CPU)
		}
		if m.RAM == nil || m.RAM.MeanBytes != "0" || m.RAM.SamplePeakBytes != "0" || !m.RAM.Complete {
			t.Fatalf("measured zero RAM lost: %+v", m.RAM)
		}
	})

	t.Run("wrong attempt and replacement runner refused", func(t *testing.T) {
		start := time.Now().UTC().Add(-20 * time.Second).Truncate(time.Second)
		window := [2]time.Time{start, start.Add(6 * time.Second)}
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)
		stub := env.stubWindow(window, []uint64{0, 3e9, 6e9}, []uint64{10 << 20, 20 << 20, 30 << 20})

		wrongAttempt := env.job
		wrongAttempt.Attempt.Attempt++
		if reason := env.collector(stub).Collect(t.Context(), env.cursor, wrongAttempt, env.rowID, 1); reason == cihealth.UsageOmissionNone {
			t.Fatal("wrong job attempt attached")
		}

		// Replacement runner (different row ID) must fail closed.
		replaced := stub
		replaced.row.RowID = "99999999-9999-4999-8999-999999999999"
		if reason := env.collector(replaced).Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionEvidenceMismatch {
			t.Fatalf("replacement runner not rejected as mismatch: %q", reason)
		}
	})

	t.Run("counter reset dropped and cadence gap downgraded to partial", func(t *testing.T) {
		start := time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Second)
		// Window > MaxJobResourceGap with a gap in the middle -> partial coverage, never verified total.
		end := start.Add(cihealth.MaxJobResourceGap + 4*time.Second)
		// Keep closing within 2*MaxJobResourceGap of now.
		shift := time.Now().UTC().Add(-5 * time.Second).Sub(end)
		start, end = start.Add(shift).Truncate(time.Second), end.Add(shift).Truncate(time.Second)
		window := [2]time.Time{start, end}
		env := setupUsageCollect(t)
		env.github.setWindow(window)
		env.seed(t, window)

		// Counter reset must fail closed.
		resetStub := env.stubWindow(window, []uint64{10e9, 5e9, 12e9}, []uint64{10 << 20, 20 << 20, 30 << 20})
		if reason := env.collector(resetStub).Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionCounterDiscontinuity {
			t.Fatalf("counter reset not rejected: %q", reason)
		}
		if _, found, _ := env.store.Read(t.Context(), env.job); found {
			t.Fatal("counter reset attached a record")
		}

		// Cadence gap: two tight samples at the start, then gap > MaxJobResourceGap before end.
		gapStub := env.stubWindow(window, []uint64{0, 2e9, 10e9}, []uint64{10 << 20, 30 << 20, 20 << 20})
		pts := []cihealth.JobResourceSample{
			{Job: env.job, RunnerIncarnation: gapStub.window.initial.RunnerIncarnation, At: start,
				CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: 0}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 10 << 20}},
			{Job: env.job, RunnerIncarnation: gapStub.window.initial.RunnerIncarnation, At: start.Add(2 * time.Second),
				CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: 2e9}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 30 << 20}},
			{Job: env.job, RunnerIncarnation: gapStub.window.initial.RunnerIncarnation, At: end,
				CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: 10e9}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 20 << 20}},
		}
		gapStub.window.read = func(_ context.Context, i int) (cihealth.JobResourceSample, cihealth.StockRunnerIncarnation, error) {
			return pts[i], gapStub.window.initial.Runtime, nil
		}
		if reason := env.collector(gapStub).Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionNone {
			t.Fatalf("valid partial gap window refused: %q", reason)
		}
		got, found, err := env.store.Read(t.Context(), env.job)
		if err != nil || !found || got.Evidence.State != cihealth.VerifiedUsagePartial || got.Evidence.Measured == nil {
			t.Fatalf("cadence gap did not downgrade to partial: %+v found=%v err=%v", got, found, err)
		}
		if got.Evidence.Measured.CPU.Complete || got.Evidence.Measured.CPU.CoveredNanoseconds != "2000000000" {
			t.Fatalf("cadence gap synthesized coverage: %+v", got.Evidence.Measured.CPU)
		}
	})
}

func TestCollectTypedProviderUsageRefusesInvalidOrCanceledInputs(t *testing.T) {
	start := time.Now().UTC().Add(-20 * time.Second).Truncate(time.Second)
	window := [2]time.Time{start, start.Add(6 * time.Second)}
	env := setupUsageCollect(t)
	env.github.setWindow(window)
	env.seed(t, window)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	req := TypedUsageCollectionRequest{
		Cursor:       env.cursor,
		PageNumber:   1,
		Producer:     &jobcounters.Producer{},
		Registration: admission.NativeCounterRegistration{},
		Ledger:       &admission.SQLiteStore{},
		Completion:   demandrepair.ExactJobCompletion{},
	}
	if reason := CollectTypedProviderUsage(canceled, env.cycleHist, env.store, env.scope, env.garm, req); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("canceled typed collection not refused: %q", reason)
	}
	if reason := CollectTypedProviderUsage(t.Context(), env.cycleHist, env.store, env.scope, env.garm, req); reason != cihealth.UsageOmissionEvidenceMismatch {
		t.Fatalf("unregistered typed collection not refused as mismatch: %q", reason)
	}
	badPage := req
	badPage.PageNumber = 0
	if reason := CollectTypedProviderUsage(t.Context(), env.cycleHist, env.store, env.scope, env.garm, badPage); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("invalid page accepted: %q", reason)
	}
}

func TestBoundedUsageWorkerOffCriticalPathAndSingleConcurrency(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var completed atomic.Int32
	block := make(chan struct{})
	started := make(chan struct{}, 1)

	var resultsMu sync.Mutex
	var results []cihealth.UsageOmissionReason

	worker := NewBoundedUsageWorker(t.Context(), 1, func(r cihealth.UsageOmissionReason) {
		resultsMu.Lock()
		results = append(results, r)
		resultsMu.Unlock()
		completed.Add(1)
	})
	defer worker.Close()

	// Submit first job which blocks inside worker.
	if !worker.TrySubmit(t.Context(), func(ctx context.Context) cihealth.UsageOmissionReason {
		cur := inFlight.Add(1)
		if cur > maxInFlight.Load() {
			maxInFlight.Store(cur)
		}
		defer inFlight.Add(-1)
		started <- struct{}{}
		select {
		case <-block:
			return cihealth.UsageOmissionNone
		case <-ctx.Done():
			return cihealth.UsageOmissionCollectionUnavailable
		}
	}) {
		t.Fatal("first job refused")
	}
	<-started

	// Fill the single queued slot; must not block.
	if !worker.TrySubmit(t.Context(), func(context.Context) cihealth.UsageOmissionReason {
		cur := inFlight.Add(1)
		if cur > maxInFlight.Load() {
			maxInFlight.Store(cur)
		}
		defer inFlight.Add(-1)
		return cihealth.UsageOmissionUnbracketed
	}) {
		t.Fatal("second queued job refused")
	}

	// Third job must drop immediately (non-blocking) when queue is full.
	if worker.TrySubmit(t.Context(), func(context.Context) cihealth.UsageOmissionReason {
		return cihealth.UsageOmissionNone
	}) {
		t.Fatal("queue overflow was not dropped")
	}

	// Canceled caller context must drop immediately.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if worker.TrySubmit(canceled, func(context.Context) cihealth.UsageOmissionReason {
		return cihealth.UsageOmissionNone
	}) {
		t.Fatal("canceled job was accepted")
	}

	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for completed.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if completed.Load() != 2 || maxInFlight.Load() != 1 {
		t.Fatalf("unexpected worker execution: completed=%d maxInFlight=%d", completed.Load(), maxInFlight.Load())
	}
	worker.Close()
	if worker.TrySubmit(t.Context(), func(context.Context) cihealth.UsageOmissionReason {
		return cihealth.UsageOmissionNone
	}) {
		t.Fatal("closed worker accepted new submission")
	}
}
