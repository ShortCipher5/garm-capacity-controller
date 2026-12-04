//go:build linux

package cihealthsource

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

const (
	defaultUsageWorkerQueue = 4
	maxUsageWorkerQueue     = 16
)

// TypedUsageCollectionRequest binds one live Producer and its original ledger
// registration to a sealed exact-job completion receipt for bounded collection
// under a single still-live context.
type TypedUsageCollectionRequest struct {
	Cursor       cihealth.HistoryCursor
	PageNumber   int
	Producer     *jobcounters.Producer
	Registration admission.NativeCounterRegistration
	Ledger       *admission.SQLiteStore
	Completion   demandrepair.ExactJobCompletion
}

// CollectTypedProviderUsage closes the producer through the typed original
// registration/completion route (Producer.CloseFromOriginalRegistration) and
// immediately hands the same closed allocation to the bounded collector and
// existing reducer under one 20-second deadline. Any wrong job/attempt,
// replacement, revoked registration, stale receipt, or unbracketed window
// fails closed without synthesizing totals.
func CollectTypedProviderUsage(
	ctx context.Context,
	history *CycleHistory,
	store *cihealth.UsageAttachmentStore,
	scope garmapi.ManagedRunningRegistrationScope,
	garm *garmapi.DemandClient,
	req TypedUsageCollectionRequest,
) cihealth.UsageOmissionReason {
	if !completedCollectionLive(ctx) || history == nil || store == nil || garm == nil ||
		req.Producer == nil || req.Ledger == nil ||
		req.PageNumber < 1 || req.PageNumber > demandrepair.CIMaxPages {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	deadline, cancel := context.WithTimeout(ctx, completedUsageTimeout)
	defer cancel()

	facts, ok := req.Registration.Facts()
	if !ok || !registrationMatchesScope(facts.Enrolled, scope) {
		return cihealth.UsageOmissionEvidenceMismatch
	}
	if err := req.Producer.CloseFromOriginalRegistration(deadline, req.Ledger, req.Registration, req.Completion); err != nil {
		return cihealth.UsageOmissionUnbracketed
	}
	window, ok := req.Producer.ExactWindow()
	if !ok || window.Execution.Job.Attempt.Source != facts.Enrolled.GitHubSource ||
		window.Execution.Job.Attempt.RepositoryID != facts.Enrolled.GitHubRepositoryID ||
		window.Execution.RunnerAgentID != facts.Row.AgentID {
		return cihealth.UsageOmissionEvidenceMismatch
	}
	collector := NewProviderJobCollector(history, store, scope, garm, req.Producer)
	return collector.Collect(deadline, req.Cursor, window.Execution.Job, facts.Row.RowID, req.PageNumber)
}

func registrationMatchesScope(enrolled cihealth.EnrolledRowScope, scope garmapi.ManagedRunningRegistrationScope) bool {
	return enrolled.SourceIdentity == scope.SourceIdentity &&
		enrolled.ControllerID == scope.ControllerID &&
		enrolled.RepositoryID == scope.RepositoryID &&
		enrolled.PoolID == scope.PoolID &&
		enrolled.ProviderName == scope.ProviderName &&
		enrolled.OwnershipFingerprint == scope.OwnershipFingerprint
}

type usageWorkItem struct {
	ctx context.Context
	run func(context.Context) cihealth.UsageOmissionReason
}

// BoundedUsageWorker executes completed-job usage collections strictly off the
// runner's critical path. One worker goroutine processes at most one job at a
// time with a bounded queue; TrySubmit never blocks and drops excess or stale
// work instead of delaying runner lifecycle operations.
type BoundedUsageWorker struct {
	mu       sync.Mutex
	life     context.Context
	cancel   context.CancelFunc
	queue    chan usageWorkItem
	onResult func(cihealth.UsageOmissionReason)
	closed   atomic.Bool
	wg       sync.WaitGroup
}

// NewBoundedUsageWorker starts a single-concurrency off-critical-path worker.
// queueSize <= 0 defaults to 4 and is capped at 16.
func NewBoundedUsageWorker(parent context.Context, queueSize int, onResult func(cihealth.UsageOmissionReason)) *BoundedUsageWorker {
	if parent == nil {
		parent = context.Background()
	}
	if queueSize <= 0 {
		queueSize = defaultUsageWorkerQueue
	}
	if queueSize > maxUsageWorkerQueue {
		queueSize = maxUsageWorkerQueue
	}
	life, cancel := context.WithCancel(parent)
	w := &BoundedUsageWorker{
		life:     life,
		cancel:   cancel,
		queue:    make(chan usageWorkItem, queueSize),
		onResult: onResult,
	}
	w.wg.Add(1)
	go w.loop()
	return w
}

// TrySubmit enqueues one bounded collection job without blocking. Returns
// false immediately if the worker is closed, the queue is full, or ctx is
// already canceled/expired.
func (w *BoundedUsageWorker) TrySubmit(ctx context.Context, run func(context.Context) cihealth.UsageOmissionReason) bool {
	if w == nil || run == nil || w.closed.Load() || !completedCollectionLive(ctx) || !completedCollectionLive(w.life) {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed.Load() || !completedCollectionLive(ctx) || !completedCollectionLive(w.life) {
		return false
	}
	select {
	case w.queue <- usageWorkItem{ctx: ctx, run: run}:
		return true
	default:
		return false
	}
}

func (w *BoundedUsageWorker) loop() {
	defer w.wg.Done()
	for {
		select {
		case <-w.life.Done():
			return
		case item := <-w.queue:
			if w.closed.Load() || !completedCollectionLive(w.life) {
				return
			}
			reason := w.execute(item)
			if w.onResult != nil {
				w.onResult(reason)
			}
		}
	}
}

func (w *BoundedUsageWorker) execute(item usageWorkItem) cihealth.UsageOmissionReason {
	if !completedCollectionLive(item.ctx) || !completedCollectionLive(w.life) {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	callCtx, cancel := context.WithTimeout(item.ctx, completedUsageTimeout)
	defer cancel()
	unbind := context.AfterFunc(w.life, cancel)
	defer unbind()
	return item.run(callCtx)
}

// Close stops accepting new work, cancels any in-flight collection, and waits
// for the worker goroutine to exit.
func (w *BoundedUsageWorker) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	already := w.closed.Swap(true)
	w.cancel()
	w.mu.Unlock()
	if !already {
		w.wg.Wait()
	}
}
