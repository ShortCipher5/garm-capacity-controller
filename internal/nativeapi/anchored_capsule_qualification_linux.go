//go:build linux && garm_disposable_qualification

package nativeapi

import (
	"context"
	"maps"
	"sync/atomic"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// pendingCapsuleQualification owns no launch or listener. It borrows the
// same Running and enrolled egress until its original, bounded context ends.
// Copies share one decision; Running independently has only one Client claim.
type pendingCapsuleQualification struct {
	state *capsuleQualificationState
}

type capsuleQualificationState struct {
	ctx      context.Context
	running  *nativecapsule.Running
	enrolled nativeegress.Birth
	policy   Policy
	budgets  nativezfs.CategoryBudgets
	plan     string
	spent    atomic.Bool
}

// prepareCapsuleQualification derives a candidate from the real held birth
// without claiming the Client, provisioning Incus, or sealing storage. It
// returns only planning data plus a process-local phase handle. No caller
// callback is supplied with the digest and asked to approve its own output.
func prepareCapsuleQualification(ctx context.Context, running *nativecapsule.Running, spec PolicySpec, enrolled nativeegress.Birth, budgets nativezfs.CategoryBudgets) (pendingCapsuleQualification, ResourcePlan, error) {
	bad := pendingCapsuleQualification{}
	if ctx == nil || ctx.Err() != nil {
		return bad, ResourcePlan{}, ErrNative
	}
	if _, bounded := ctx.Deadline(); !bounded || running == nil ||
		running.CheckFreshAnchoredQualificationBirth(ctx) != nil || running.CheckOwnerPreviewEgress(ctx, enrolled) != nil {
		return bad, ResourcePlan{}, ErrNative
	}
	storage := running.Storage()
	if storage.CapsuleID != running.BirthID() || enrolled.Record().BirthID != running.BirthID() ||
		spec.NativeSHA256 != running.NativeSHA256() || spec.LauncherSHA256 != running.LauncherSHA256() {
		return bad, ResourcePlan{}, ErrNative
	}
	budgets.Categories = maps.Clone(budgets.Categories)
	if nativezfs.ValidateCategoryBudgets(storage.QuotaBytes, budgets) != nil {
		return bad, ResourcePlan{}, ErrPolicy
	}
	policy, plan, err := compileCapsuleQualificationPlan(spec, storage, enrolled.Policy())
	if err != nil {
		return bad, ResourcePlan{}, err
	}
	if !eligibleCapsuleEgress(ctx, running, policy, enrolled) || running.CheckFreshAnchoredQualificationBirth(ctx) != nil {
		return bad, ResourcePlan{}, ErrNative
	}
	return pendingCapsuleQualification{state: &capsuleQualificationState{
		ctx: ctx, running: running, enrolled: enrolled, policy: policy, budgets: budgets, plan: plan.Digest(),
	}}, plan, nil
}

// compileCapsuleQualificationPlan is purely planning. It cannot authenticate
// a native process or egress. Empty binding fields are filled from the current
// birth; nonempty reviewed constraints must already agree. Native/launcher
// measurements are compared to the held Running by the caller, not rewritten.
func compileCapsuleQualificationPlan(spec PolicySpec, storage nativezfs.Record, network nativeegress.Policy) (Policy, ResourcePlan, error) {
	none := ResourcePlan{}
	domain, egress := storage.CapsuleID, network.Digest()
	if spec.Version != PartitionPolicyVersion || !hash(domain) || !hash(egress) || !resourceDataset(storage.Dataset) ||
		spec.DomainID != "" && spec.DomainID != domain || spec.EgressDigest != "" && spec.EgressDigest != egress {
		return Policy{}, none, ErrPolicy
	}
	spec.DomainID, spec.EgressDigest = domain, egress
	spec.Pools = maps.Clone(spec.Pools)
	dataset := storage.Dataset + "/pool"
	for id, pool := range spec.Pools {
		if pool.ZFSDataset != "" && pool.ZFSDataset != dataset {
			return Policy{}, none, ErrPolicy
		}
		pool.ZFSDataset = dataset
		spec.Pools[id] = pool
	}
	p, err := NewPolicy(spec)
	if err != nil {
		return Policy{}, none, err
	}
	plan, err := p.planFreshResources(storage.Dataset, &network)
	if err != nil || !plan.uplink || !hash(plan.Digest()) {
		return Policy{}, none, ErrPolicy
	}
	return p, plan, nil
}

func (p pendingCapsuleQualification) takeIndependentApproval(approval string) (*capsuleQualificationState, error) {
	s := p.state
	if s == nil || !s.spent.CompareAndSwap(false, true) || s.ctx == nil || s.ctx.Err() != nil {
		return nil, ErrNative
	}
	if !hash(approval) || approval != s.plan {
		return nil, ErrPolicy
	}
	return s, nil
}

// finish consumes a decision obtained from outside this phase in the
// qualification runner's independently authorized input. Comparing digests
// binds it to the candidate but does not authenticate a human approver; no
// caller may feed the computed digest back automatically. Failures leave
// durable evidence in place. Success returns no Client and starts no server.
func (p pendingCapsuleQualification) finish(approvedPlan string) error {
	s, err := p.takeIndependentApproval(approvedPlan)
	if err != nil {
		return err
	}
	if s.running == nil || s.running.CheckFreshAnchoredQualificationBirth(s.ctx) != nil ||
		s.running.CheckOwnerPreviewEgress(s.ctx, s.enrolled) != nil {
		return ErrNative
	}
	preview, err := newAnchoredCapsuleWithEgressPreview(s.ctx, s.running, s.policy, s.enrolled, approvedPlan)
	if err != nil {
		return err
	}
	defer preview.latch.Close() // Drop only the qualification descriptors, never recover/clean a birth.
	if s.running.SealStorageBudgets(s.ctx, s.budgets) != nil || preview.verify(s.ctx) != nil || s.ctx.Err() != nil {
		return ErrNative
	}
	return nil
}
