//go:build linux && garm_disposable_qualification

package nativeapi

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

func TestCapsuleQualificationCompileUsesExactObservedBirthAndEgress(t *testing.T) {
	base, network := egressFixture(t)
	spec := base.spec
	spec.Version, spec.DomainID, spec.EgressDigest = PartitionPolicyVersion, "", ""
	pool := spec.Pools["pool"]
	pool.ZFSDataset = ""
	spec.Pools = map[string]Pool{"pool": pool}
	storage := nativezfs.Record{CapsuleID: strings.Repeat("a", 64), Dataset: "tank/isolated-birth"}
	policy, plan, err := compileCapsuleQualificationPlan(spec, storage, network)
	if err != nil || policy.DomainID() != storage.CapsuleID || plan.parent != storage.Dataset || !plan.uplink ||
		policy.spec.EgressDigest != network.Digest() || policy.spec.Pools["pool"].ZFSDataset != storage.Dataset+"/pool" {
		t.Fatal("canonical candidate was not bound to observed values", err)
	}
	if spec.DomainID != "" || spec.EgressDigest != "" || spec.Pools["pool"].ZFSDataset != "" {
		t.Fatal("candidate rewrote its caller's original policy")
	}
	old := plan.Digest()
	original := plan.Requests()
	exported := plan.Requests()
	exported[0].Body = "{}"
	if plan.Requests()[0] != original[0] {
		t.Fatal("changing detached candidate requests affected the exact plan")
	}
	mutated := storage
	mutated.Dataset = "tank/replacement"
	_, plan, err = compileCapsuleQualificationPlan(spec, mutated, network)
	if err != nil || plan.Digest() == old {
		t.Fatal("different quota parent retained old approval", err)
	}
	for _, change := range []func(*PolicySpec){
		func(s *PolicySpec) { s.DomainID = strings.Repeat("f", 64) },
		func(s *PolicySpec) { s.EgressDigest = strings.Repeat("e", 64) },
		func(s *PolicySpec) {
			pool := s.Pools["pool"]
			pool.ZFSDataset = "tank/unapproved/pool"
			s.Pools = map[string]Pool{"pool": pool}
		},
		func(s *PolicySpec) { s.Version = EgressPolicyVersion },
	} {
		changed := spec
		change(&changed)
		if _, _, err := compileCapsuleQualificationPlan(changed, storage, network); err != ErrPolicy {
			t.Fatalf("conflicting binding was not refused: %v", err)
		}
	}
	if _, _, err := compileCapsuleQualificationPlan(spec, storage, nativeegress.Policy{}); err != ErrPolicy {
		t.Fatal("missing egress silently selected isolated fallback", err)
	}
}

func TestCapsuleQualificationDecisionSharedAndOneShot(t *testing.T) {
	digest := strings.Repeat("b", 64)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	q := pendingCapsuleQualification{state: &capsuleQualificationState{ctx: ctx, plan: digest}}
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		alias := q
		wg.Go(func() {
			_, err := alias.takeIndependentApproval(digest)
			if err == nil {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || q.finish(digest) != ErrNative {
		t.Fatal("clones shared no one-shot fence", won.Load())
	}
	q = pendingCapsuleQualification{state: &capsuleQualificationState{ctx: ctx, plan: digest}}
	if q.finish(strings.Repeat("c", 64)) != ErrPolicy || q.finish(digest) != ErrNative {
		t.Fatal("changed approval retried")
	}
	q = pendingCapsuleQualification{state: &capsuleQualificationState{ctx: ctx, plan: digest}}
	if q.finish(digest) != ErrNative {
		t.Fatal("correct digest and no runtime produced verification")
	}
	cancel()
	q = pendingCapsuleQualification{state: &capsuleQualificationState{ctx: ctx, plan: digest}}
	if q.finish(digest) != ErrNative {
		t.Fatal("expired original context accepted")
	}
}

func TestCapsuleQualificationPrepareRejectsAbsentOrUnboundedOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, input := range []struct {
		ctx     context.Context
		running *nativecapsule.Running
	}{{nil, nil}, {context.Background(), &nativecapsule.Running{}}, {ctx, nil}, {ctx, &nativecapsule.Running{}}} {
		p, plan, err := prepareCapsuleQualification(input.ctx, input.running, PolicySpec{}, nativeegress.Birth{}, nativezfs.CategoryBudgets{})
		if err != ErrNative || p.state != nil || plan.Digest() != "" {
			t.Fatal("missing runtime produced a qualification candidate", err)
		}
	}
}
