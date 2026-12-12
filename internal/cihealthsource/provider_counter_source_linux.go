//go:build linux

package cihealthsource

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

// providerJobCounterSource adapts the installed provider-local custody
// producer to the collector's private counter-reader contract. The producer
// is the only repository source that positively proves the original provider
// allocation, the workload process epoch and exclusive exact-job assignment
// for the sampled window; this adapter only re-checks that the collector's
// independently read execution and row are exactly the ones the producer
// joined, then serves the retained window.
type providerJobCounterSource struct {
	producer *jobcounters.Producer
}

func (s providerJobCounterSource) EvidenceClass() cihealth.AttributionEvidenceClass {
	return cihealth.EvidenceProviderJobCustody
}

func (s providerJobCounterSource) diskQualified() bool {
	return s.producer != nil && s.producer.DiskQualified()
}

// openExclusive refuses any execution or row that is not exactly the one the
// producer closed its custody window against. A sibling attempt, a replaced
// runner registration, a same-name replacement incarnation or a foreign row
// all fail closed here, before any retained point is served. The origin is
// minted from the collector's freshly read row only after its identity
// matches the producer's retained original-allocation identity field for
// field; the fresh observation time is not an identity.
func (s providerJobCounterSource) openExclusive(ctx context.Context, x cihealth.StockJobExecutionObservation, row cihealth.StockRowEvidence) (exclusiveCounterWindow, cihealth.UsageOmissionReason) {
	if ctx == nil || ctx.Err() != nil || s.producer == nil {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}
	w, ok := s.producer.ExactWindow()
	if !ok {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}
	if w.Execution.Job != x.Job || w.Execution.RunnerAgentID != x.RunnerAgentID ||
		w.Execution.State != cihealth.StockJobObservedEnded || x.State != cihealth.StockJobObservedEnded ||
		!w.Execution.StartedAt.Equal(x.StartedAt) || !w.Execution.EndedAt.Equal(x.EndedAt) {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionOverlap
	}
	if !sameStockRowIdentity(w.Row, row) {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionEvidenceMismatch
	}
	origin := cihealth.VerifiedProviderOrigin{
		Row: row, Incarnation: w.Runtime,
		InstanceCreatedAt: w.CreatedAt, AllocationObservedAt: w.AllocAt,
	}
	var placement *cihealth.ExecutionPlacement
	if w.Placement.Valid() && w.Placement.RunnerID == row.AgentID {
		placement = &w.Placement
	}
	return exclusiveCounterWindow{
		placement: placement,
		origin:    origin, initial: w.Initial, closing: w.Closing, execution: w.Execution,
		count: w.Count, maxGap: w.MaxGap, read: w.Read, current: w.Current,
	}, cihealth.UsageOmissionNone
}

// sameStockRowIdentity compares the exact authenticated row identity. The
// observation time is deliberately excluded: two independent reads of one
// original row observe it at different instants without changing its identity.
func sameStockRowIdentity(a, b cihealth.StockRowEvidence) bool {
	return a.SourceIdentity == b.SourceIdentity && a.ControllerID == b.ControllerID &&
		a.RepositoryID == b.RepositoryID && a.PoolID == b.PoolID && a.RowID == b.RowID &&
		a.ProviderName == b.ProviderName && a.OwnershipFingerprint == b.OwnershipFingerprint &&
		a.AgentID == b.AgentID
}

// NewProviderJobCollector binds one installed custody producer to the bounded
// completed-job collector with the qualified custody matrix. The default
// collector keeps the stock-only documented matrix and stays fail-closed;
// only this constructor qualifies the provider-origin join, epoch, exclusive
// window and the CPU/RAM counters the producer proves. It registers no
// scheduler and grants no sizing, enforcement or teardown authority.
func NewProviderJobCollector(history *CycleHistory, store *cihealth.UsageAttachmentStore, scope garmapi.ManagedRunningRegistrationScope, garm *garmapi.DemandClient, producer *jobcounters.Producer) *completedJobCollector {
	return &completedJobCollector{
		history: history, store: store, scope: scope, garm: garm,
		counters: providerJobCounterSource{producer: producer},
		matrix:   cihealth.ProviderCustodyMatrix(),
	}
}

// Compile-time contract check.
var _ exclusiveJobCounterSource = providerJobCounterSource{}
