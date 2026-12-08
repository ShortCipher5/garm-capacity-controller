//go:build linux && garm_protected_worker_phase_review

package nativecontrol

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

// The outer TLS exchange is real localhost mTLS; net.Pipe and the fixture
// counter callback are deliberately synthetic. This does not satisfy the
// actual server constructor's AF_UNIX, original PIDFD, and custody checks.
func TestProtectedWorkerPointAuthenticatedOneShot(t *testing.T) {
	for _, mode := range []string{"active", "end", "replay", "replace", "wrong-source-result"} {
		t.Run(mode, func(t *testing.T) {
			pin := fixturePhasePin()
			id := pin.pointIdentity()
			life, cancel := context.WithCancel(t.Context())
			defer cancel()
			var handler atomic.Pointer[http.Handler]
			var calls atomic.Int32
			srv, ctl, foreign := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				(*handler.Load()).ServeHTTP(w, r)
			}))
			capture := func(ctx context.Context) (localWorkerPhaseReading, error) {
				calls.Add(1)
				c, peer := net.Pipe()
				done := make(chan struct{})
				go func() { defer close(done); runPhaseFixturePeer(peer, pin, mode) }()
				defer func() { _ = c.Close(); <-done }()
				point, err := readWorkerPhaseExchange(ctx, c, pin, func() bool { return true }, phaseFixtureAccounting)
				if mode == "wrong-source-result" {
					point.allocation.Job.JobID++
				}
				return point, err
			}
			h := workerPointHandler(life, fingerprint(ctl), id, capture)
			handler.Store(&h)
			owner := nativeidentity.Fingerprint(srv.Certificate().Raw)
			c, err := newProtectedWorkerPointReader(srv.URL, ctl, owner, fingerprint(ctl), id)
			if err != nil {
				t.Fatal(err)
			}
			wrong := id
			wrong.dispatch[0]++
			wrongPin, _ := newProtectedWorkerPointReader(srv.URL, ctl, owner, fingerprint(ctl), wrong)
			wrongRole, _ := newProtectedWorkerPointReader(srv.URL, foreign, owner, fingerprint(foreign), id)
			for _, invalid := range []*protectedWorkerPointReader{wrongPin, wrongRole} {
				if got, err := invalid.read(t.Context()); err == nil || got != (remoteWorkerPhasePoint{}) || calls.Load() != 0 {
					t.Fatal("wrong role or dispatch consumed the original owner channel")
				}
			}
			wire, _ := id.wireScope()
			legacy, _ := newFreshSampleReader(srv.URL, ctl, owner, fingerprint(ctl), wire)
			spoofVersion, _ := newFreshProtocolReader(freshProtocol{protectedFreshProtocol().path, freshVersion},
				srv.URL, ctl, owner, fingerprint(ctl), wire)
			for _, invalid := range []*freshSampleReader{legacy, spoofVersion} {
				if got, err := invalid.read(t.Context()); err == nil || got != (freshSample{}) || calls.Load() != 0 {
					t.Fatal("ordinary freshness protocol reached protected capture")
				}
			}
			before := time.Now()
			got, err := c.read(t.Context())
			if mode == "active" {
				if err != nil || got.id != id || !validFreshBracket(got.controllerFrom, got.controllerThrough) ||
					got.controllerFrom.Before(before) || got.controllerThrough.After(time.Now()) ||
					got.counters.CPU == nil || *got.counters.CPU != 37000 || got.counters.RAM == nil || *got.counters.RAM != 0 {
					t.Fatal("exact protected localhost fixture point was lost", err)
				}
			} else if err == nil || got != (remoteWorkerPhasePoint{}) {
				t.Fatal("nonactive, revoked or replaced Worker emitted a point")
			}
			// Even a fresh nonce after a failed or lost first attempt cannot
			// retry the original Worker channel.
			if got, err := c.read(t.Context()); err == nil || got != (remoteWorkerPhasePoint{}) || calls.Load() != 1 {
				t.Fatal("same Worker activation reused across controller requests")
			}
		})
	}
}

func TestProtectedWorkerPointNoDowngradeOrMissingIdentity(t *testing.T) {
	id := fixturePhasePin().pointIdentity()
	originalScope, ok := id.wireScope()
	if !ok || originalScope.Fingerprint == id.allocation.Fingerprint || !hash(originalScope.Fingerprint) {
		t.Fatal("real held scope leaked as a transport binding")
	}
	for _, mutate := range []func(*workerPointIdentity){
		func(x *workerPointIdentity) { x.epoch[0]++ },
		func(x *workerPointIdentity) { x.dispatch[0]++ },
		func(x *workerPointIdentity) { x.allocation.Fingerprint = strings.Repeat("a", 64) },
	} {
		changed := id
		mutate(&changed)
		if wire, ok := changed.wireScope(); !ok || wire.Fingerprint == originalScope.Fingerprint {
			t.Fatal("exact original binding survived an epoch, dispatch or hold change")
		}
	}
	if s, err := newProtectedWorkerPointOwner(t.Context(), nil, protectedWorkerPhasePin{}, nil, nil, ""); err == nil || s != nil {
		t.Fatal("scopeless source constructed an owner")
	}
	id.epoch = [32]byte{}
	if _, ok := id.wireScope(); ok {
		t.Fatal("unknown worker epoch bound")
	}
}
