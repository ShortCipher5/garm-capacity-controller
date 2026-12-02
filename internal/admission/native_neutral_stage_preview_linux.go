//go:build linux

package admission

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

// NeutralCapturePreviewSeal transfers only the original sealed, bounded
// observations from the same-process harness. It grants no authority.
type NeutralCapturePreviewSeal struct {
	Launch                                         nativeapi.ProtectedLaunchFacts
	StartedAt, SealedAt                            time.Time
	StopClaimID, StopIntentDigest, StopOperationID string
	Snapshot                                       jobcounters.ProvisionalSnapshot
}

// StageNeutralCapturePreview formats typed local observations against canonical
// evidence, then calls the existing atomic verifier. The verifier independently
// rebuilds the expectation again to guard against intervening changes or DELETE.
// This is a disposable-stack bridge, not a transport route.
func (s *SQLiteStore) StageNeutralCapturePreview(ctx context.Context, ownerTLS *tls.ConnectionState, permit string, seal NeutralCapturePreviewSeal) error {
	if s == nil || s.RuntimeLineageBound() || ctx == nil || ctx.Err() != nil || ownerTLS == nil {
		return errNeutralPermit
	}
	if _, ready, err := s.ReadNeutralStopProof(ctx, ownerTLS, permit, seal.StopClaimID); err != nil || !ready {
		return errNeutralPermit
	}
	var want neutralCaptureExpectation
	if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		want, _, err = neutralExpected(tx, permit)
		return err
	}); err != nil {
		return errNeutralPermit
	}
	raw, err := marshalNeutralPreviewSeal(want, seal)
	if err != nil {
		return err
	}
	return s.consumeNeutralCapture(ctx, ownerTLS, permit, raw)
}

func marshalNeutralPreviewSeal(want neutralCaptureExpectation, seal NeutralCapturePreviewSeal) ([]byte, error) {
	scope := neutralWireExpectation(want).Scope
	if !sameNeutralPreviewLaunch(want.Launch.Facts, seal.Launch) || seal.StopClaimID != scope.StopClaimID ||
		seal.StopIntentDigest != scope.StopIntentDigest || seal.StopOperationID != scope.StopOperationID ||
		seal.Snapshot.Truncated || len(seal.Snapshot.Points) < 2 || len(seal.Snapshot.Points) > cihealth.MaxAllocationWindowPoints ||
		seal.StartedAt.IsZero() || !seal.SealedAt.After(seal.StartedAt) {
		return nil, errNeutralPermit
	}
	r := neutralcapture.Request{Version: neutralcapture.Version, Scope: scope,
		StartedAt: seal.StartedAt.UTC().Format(time.RFC3339Nano), SealedAt: seal.SealedAt.UTC().Format(time.RFC3339Nano),
		Points: make([]neutralcapture.Point, 0, len(seal.Snapshot.Points))}
	for _, p := range seal.Snapshot.Points {
		if p.Device != "" || p.DiskReadBytes != nil || p.DiskWriteBytes != nil ||
			p.CgroupIno == 0 || p.CgroupDev != seal.Launch.CgroupDevice || p.CgroupIno != seal.Launch.CgroupInode {
			return nil, errNeutralPermit
		}
		r.Points = append(r.Points, neutralcapture.Point{Device: p.CgroupDev, Inode: p.CgroupIno,
			Before: p.Before.UTC().Format(time.RFC3339Nano), After: p.After.UTC().Format(time.RFC3339Nano),
			CPU: p.CPUNanos, RAM: p.MemoryBytes})
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > neutralcapture.MaxBodyBytes {
		return nil, errNeutralPermit
	}
	return raw, nil
}

func sameNeutralPreviewLaunch(a, b nativeapi.ProtectedLaunchFacts) bool {
	// SQLite JSON round trip loses monotonic data and may replace a time
	// location. Equality must compare instants without changing any identity.
	a.IntentAt, a.ReadAt = a.IntentAt.UTC(), a.ReadAt.UTC()
	b.IntentAt, b.ReadAt = b.IntentAt.UTC(), b.ReadAt.UTC()
	return a == b
}
