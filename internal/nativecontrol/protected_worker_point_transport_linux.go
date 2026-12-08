//go:build linux && garm_protected_worker_phase_review

package nativecontrol

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

const workerPointOfferBudget = 15 * time.Second

func protectedFreshProtocol() freshProtocol {
	return freshProtocol{"/v1/native/qualification/protected-worker-point", "native-protected-worker-point/v1"}
}

// Owned by the reviewed launch boundary, not supplied by an HTTP caller.
// This is a copy of the exact pin, not an independent grant or issuer.
type workerPointIdentity struct {
	allocation jobcounters.FreshScope
	epoch      [32]byte
	dispatch   [16]byte
}

func (p protectedWorkerPhasePin) pointIdentity() workerPointIdentity {
	return workerPointIdentity{p.allocation, p.epoch, p.dispatch}
}

func (id workerPointIdentity) wireScope() (jobcounters.FreshScope, bool) {
	if !validFreshScope(id.allocation) || id.epoch == [32]byte{} || id.dispatch == [16]byte{} {
		return jobcounters.FreshScope{}, false
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("garm-protected-worker-point/v1\x00"))
	_, _ = digest.Write(id.epoch[:])
	_, _ = digest.Write(id.dispatch[:])
	scope := workerAllocationDigest(id.allocation)
	_, _ = digest.Write(scope[:])
	out := id.allocation
	// A commitment for this wire protocol only, never passed into Producer.
	out.Fingerprint = hex.EncodeToString(digest.Sum(nil))
	return out, true
}

// Constructs an unstarted one-shot server from an independently enrolled
// original Worker pin and the same held allocation Producer. It never
// opens a PID, listens, provisions an owner, or infers job exclusivity. It
// takes ownership of accepted even on refusal. An unserved socket is closed
// at the original bounded offer deadline or when life is canceled. Job
// principal/socket isolation is a launcher duty.
func newProtectedWorkerPointOwner(life context.Context, accepted *net.UnixConn, pin protectedWorkerPhasePin,
	producer *jobcounters.Producer, cfg *tls.Config, controller string) (*http.Server, error) {
	if accepted == nil {
		return nil, ErrControl
	}
	taken := false
	defer func() {
		if !taken {
			_ = accepted.Close()
		}
	}()
	window, ok := newFreshWindow(time.Now(), life)
	if !ok {
		return nil, ErrControl
	}
	ctx, cancel := context.WithDeadline(life, window.until)
	defer cancel()
	lifetime, cancelOffer := context.WithTimeout(life, workerPointOfferBudget)
	defer func() {
		if !taken {
			cancelOffer()
		}
	}()
	id := pin.pointIdentity()
	if _, ok := id.wireScope(); !ok {
		return nil, ErrControl
	}
	frozen, err := freezeFreshTLS(cfg)
	if err != nil || !hash(controller) || fingerprint(frozen) == controller || !pin.currentPeer(accepted) {
		return nil, ErrControl
	}
	scope, err := producer.FreshProbeScope(ctx)
	if err != nil || scope != id.allocation || !window.active(time.Now(), life, ctx) {
		return nil, ErrControl
	}
	stopScrap := context.AfterFunc(lifetime, func() { _ = accepted.Close() })
	handler := workerPointHandler(lifetime, controller, id, func(ctx context.Context) (localWorkerPhaseReading, error) {
		defer stopScrap()
		return readProtectedWorkerPhase(ctx, accepted, pin, producer)
	})
	srv, err := newFreshProtocolServer(frozen, handler)
	if err != nil || !window.active(time.Now(), lifetime, ctx) {
		stopScrap()
		return nil, ErrControl
	}
	taken = true
	return srv, nil
}

// Test seam for the transport, not a constructor for a real sample source.
// An authenticated exact request burns the single accepted channel before
// reading; canceled capture, failed replies and retries cannot renew it.
func workerPointHandler(life context.Context, controller string, id workerPointIdentity,
	capture func(context.Context) (localWorkerPhaseReading, error)) http.Handler {
	wire, ok := id.wireScope()
	if !ok || capture == nil {
		return http.NotFoundHandler()
	}
	var consumed atomic.Bool
	return freshProtocolHandler(protectedFreshProtocol(), life, controller, wire, time.Now,
		func(ctx context.Context, _ jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
			if !consumed.CompareAndSwap(false, true) {
				return jobcounters.FreshCounters{}, ErrControl
			}
			point, err := capture(ctx)
			if err != nil || point.epoch != id.epoch || point.allocation != id.allocation ||
				!validFreshBracket(point.point.from, point.point.to) {
				return jobcounters.FreshCounters{}, ErrControl
			}
			return point.point.value, nil
		})
}

type protectedWorkerPointReader struct {
	reader *freshSampleReader
	id     workerPointIdentity
}

// These local bounds enclose one remote authenticated exchange and a point
// during the same protected Worker phase. No owner timestamps cross the
// wire. No claim about the whole job, GitHub UTC, peak, sizing or capacity.
type remoteWorkerPhasePoint struct {
	id                                workerPointIdentity
	controllerFrom, controllerThrough time.Time
	counters                          jobcounters.FreshCounters
}

func newProtectedWorkerPointReader(endpoint string, cfg *tls.Config, owner, controller string,
	id workerPointIdentity) (*protectedWorkerPointReader, error) {
	wire, ok := id.wireScope()
	if !ok {
		return nil, ErrControl
	}
	r, err := newFreshProtocolReader(protectedFreshProtocol(), endpoint, cfg, owner, controller, wire)
	if err != nil {
		return nil, ErrControl
	}
	return &protectedWorkerPointReader{r, id}, nil
}

func (r *protectedWorkerPointReader) read(ctx context.Context) (remoteWorkerPhasePoint, error) {
	if r == nil || r.reader == nil {
		return remoteWorkerPhasePoint{}, ErrControl
	}
	p, err := r.reader.read(ctx)
	if err != nil {
		return remoteWorkerPhasePoint{}, ErrControl
	}
	return remoteWorkerPhasePoint{r.id, p.from, p.to, p.value}, nil
}
