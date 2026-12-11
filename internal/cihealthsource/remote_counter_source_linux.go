//go:build linux

package cihealthsource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
)

// RemoteOwnerUsageRequest binds the controller-side sealed ledger registration
// and GitHub exact completion receipt to the pinned mTLS client for the
// host-domain owner that holds the original workload cgroup.
type RemoteOwnerUsageRequest struct {
	Owner        *nativecontrol.CounterWindowClient
	Ledger       *admission.SQLiteStore
	Registration admission.NativeCounterRegistration
	Completion   demandrepair.ExactJobCompletion
}

type remoteOwnerCounterSource struct {
	req  RemoteOwnerUsageRequest
	disk *atomic.Bool
}

func (s remoteOwnerCounterSource) EvidenceClass() cihealth.AttributionEvidenceClass {
	return cihealth.EvidenceProviderJobCustody
}

func (s remoteOwnerCounterSource) diskQualified() bool {
	return s.disk != nil && s.disk.Load()
}

func (s remoteOwnerCounterSource) openExclusive(ctx context.Context, x cihealth.StockJobExecutionObservation, row cihealth.StockRowEvidence) (exclusiveCounterWindow, cihealth.UsageOmissionReason) {
	if !completedCollectionLive(ctx) || s.req.Owner == nil || s.req.Ledger == nil || !s.req.Registration.Current() {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}
	regFacts, ok := s.req.Registration.Facts()
	if !ok {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}
	completionObs, err := s.req.Ledger.JoinCounterCompletion(ctx, s.req.Registration, s.req.Completion)
	if err != nil {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionUnbracketed
	}
	compFacts, ok := completionObs.Facts()
	if !ok {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionUnbracketed
	}
	if compFacts.Job != x.Job || compFacts.RunnerID != x.RunnerAgentID ||
		x.State != cihealth.StockJobObservedEnded ||
		!compFacts.StartedAt.Equal(x.StartedAt) || !compFacts.CompletedAt.Equal(x.EndedAt) {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionOverlap
	}
	if !sameStockRowIdentity(regFacts.Row, row) ||
		compFacts.ResourceID != regFacts.ResourceID ||
		compFacts.StockSourceID != row.SourceIdentity ||
		compFacts.StockInstanceUUID != row.RowID ||
		compFacts.StockPoolUUID != row.PoolID {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionEvidenceMismatch
	}

	// The existing owner hold is strictly shorter than or equal to 24h,
	// and must cover the pre-start observation through the closing check.
	// Do not promise an exact-duration window without that custody.
	if x.EndedAt.Sub(x.StartedAt) >= cihealth.MaxJobResourceWindow {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionUnbracketed
	}
	resp, err := s.req.Owner.ReadCounterWindow(ctx, regFacts.PermitID, regFacts.ResourceID, x.StartedAt, x.EndedAt)
	if err != nil {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}
	if resp.Request.DomainID != regFacts.DomainID ||
		resp.Request.PolicyDigest != regFacts.PolicyDigest ||
		resp.Request.PermitID != regFacts.PermitID ||
		resp.Request.ResourceID != regFacts.ResourceID ||
		resp.Runtime.UUID != regFacts.ResourceID ||
		resp.Runtime.InstanceName != regFacts.InstanceName ||
		len(resp.Points) > completedUsageSampleLimit {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionEvidenceMismatch
	}

	digest := remoteRunnerDigest(resp.Runtime, row)
	origin := cihealth.VerifiedProviderOrigin{
		Row:                  row,
		Incarnation:          resp.Runtime,
		InstanceCreatedAt:    resp.InstanceCreatedAt.UTC(),
		AllocationObservedAt: resp.AllocationObservedAt.UTC(),
	}
	initial := cihealth.StockJobResourceBinding{
		Job:               x.Job,
		RunnerIncarnation: digest,
		RunnerAgentID:     x.RunnerAgentID,
		StockSourceID:     row.SourceIdentity,
		StockInstanceUUID: row.RowID,
		StockPoolUUID:     row.PoolID,
		Runtime:           resp.Runtime,
		ObservedAt:        resp.OpeningObservedAt.UTC(),
		State:             cihealth.StockRunnerObservedRunning,
	}
	closing := initial
	closing.ObservedAt = resp.ClosingObservedAt.UTC()

	current := func() bool {
		if !completedCollectionLive(ctx) || !s.req.Registration.Current() {
			return false
		}
		got, ok := completionObs.Facts()
		return ok && got == compFacts
	}
	if !current() {
		return exclusiveCounterWindow{}, cihealth.UsageOmissionCollectionUnavailable
	}

	if s.disk != nil {
		s.disk.Store(resp.DiskDevice != "")
	}
	points := resp.Points
	runtime := resp.Runtime
	job := x.Job
	read := func(readCtx context.Context, i int) (cihealth.JobResourceSample, cihealth.StockRunnerIncarnation, error) {
		if !completedCollectionLive(readCtx) || !current() || i < 0 || i >= len(points) {
			return cihealth.JobResourceSample{}, cihealth.StockRunnerIncarnation{}, ErrCycleHistory
		}
		pt := points[i]
		sample := cihealth.JobResourceSample{
			Job:               job,
			RunnerIncarnation: digest,
			At:                pt.After.UTC(),
			CPUTimeNanos:      remoteResourceValue(pt.CPUNanos),
			RAMBytes:          remoteResourceValue(pt.MemoryBytes),
			DiskReadBytes:     remoteResourceValue(pt.DiskReadBytes),
			DiskWriteBytes:    remoteResourceValue(pt.DiskWriteBytes),
			DiskUsedBytes:     remoteResourceValue(pt.DiskUsedBytes),
		}
		if !completedCollectionLive(readCtx) || !current() {
			return cihealth.JobResourceSample{}, cihealth.StockRunnerIncarnation{}, ErrCycleHistory
		}
		return sample, runtime, nil
	}

	var placement *cihealth.ExecutionPlacement
	if regFacts.Placement.Valid() && regFacts.Placement.RunnerID == row.AgentID {
		placement = &regFacts.Placement
	}
	return exclusiveCounterWindow{
		placement: placement,
		origin:    origin,
		initial:   initial,
		closing:   closing,
		execution: x,
		count:     len(points),
		maxGap:    cihealth.MaxJobResourceGap,
		read:      read,
		current:   current,
	}, cihealth.UsageOmissionNone
}

func remoteResourceValue(v *uint64) cihealth.ResourceValue {
	if v == nil {
		return cihealth.ResourceValue{}
	}
	return cihealth.ResourceValue{Known: true, Value: *v}
}

func remoteRunnerDigest(r cihealth.StockRunnerIncarnation, row cihealth.StockRowEvidence) string {
	h := sha256.New()
	fmt.Fprintf(h, "garm-ci-job-runner-incarnation/v1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s",
		r.PeerFingerprint, r.Member, r.Project, r.InstanceName, r.UUID, r.Generation, r.BootID,
		r.ProcessStartTicks, r.StartedAt.UTC().Format(time.RFC3339Nano), row.SourceIdentity, row.RowID)
	return hex.EncodeToString(h.Sum(nil))
}

// NewRemoteProviderJobCollector binds a remote host-domain owner's pinned mTLS
// CounterWindowClient and controller-side original ledger registration to the
// existing bounded completed-job collector under ProviderCustodyMatrix.
func NewRemoteProviderJobCollector(
	history *CycleHistory,
	store *cihealth.UsageAttachmentStore,
	scope garmapi.ManagedRunningRegistrationScope,
	garm *garmapi.DemandClient,
	req RemoteOwnerUsageRequest,
) *completedJobCollector {
	return &completedJobCollector{
		history:  history,
		store:    store,
		scope:    scope,
		garm:     garm,
		counters: remoteOwnerCounterSource{req: req, disk: &atomic.Bool{}},
		matrix:   cihealth.ProviderCustodyMatrix(),
	}
}

// CollectRemoteProviderJobUsage resolves this background owner's committed
// workflow cursor for job and runs the existing bounded collector over the
// pinned mTLS owner counter window transport.
func (s *BackgroundCycleHistory) CollectRemoteProviderJobUsage(
	ctx context.Context,
	store *cihealth.UsageAttachmentStore,
	scope garmapi.ManagedRunningRegistrationScope,
	garm *garmapi.DemandClient,
	job cihealth.JobKey,
	rowID string,
	pageNumber int,
	req RemoteOwnerUsageRequest,
) cihealth.UsageOmissionReason {
	if !completedCollectionLive(ctx) || store == nil || garm == nil || req.Owner == nil || req.Ledger == nil {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	k := job.Attempt
	history, cursor, life, ok := s.resolveCollectionScope(cihealth.HistoryScope{
		Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID,
	})
	if !ok {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unbind := context.AfterFunc(life, cancel)
	defer unbind()
	return NewRemoteProviderJobCollector(history, store, scope, garm, req).Collect(callCtx, cursor, job, rowID, pageNumber)
}

var _ exclusiveJobCounterSource = remoteOwnerCounterSource{}
