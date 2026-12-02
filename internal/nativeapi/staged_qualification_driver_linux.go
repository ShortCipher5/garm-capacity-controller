//go:build linux && garm_disposable_qualification

package nativeapi

import (
	"context"
	"crypto/ed25519"
	"maps"
	"sync/atomic"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

const disposableCapsuleApprovalDomain = "garm-disposable-capsule-resource-approval/v1\x00"

type stagedQualificationDriver struct {
	state *stagedQualificationState
}

type stagedQualificationState struct {
	ctx            context.Context
	staged         *nativecapsule.Staged
	storage        nativezfs.Birth
	egress         nativeegress.Birth
	policy         Policy
	budgets        nativezfs.CategoryBudgets
	quotaHelperSHA string
	planDigest     string
	approver       [ed25519.PublicKeySize]byte
	spent          atomic.Bool
}

// prepareStagedQualificationDriver borrows already held objects from authorized
// disposable staging. It does not create host ZFS/egress state, release the
// native daemon or spawn a server. The approver key is independently enrolled
// and pinned by the qualification operator, not sent alongside an approval.
func prepareStagedQualificationDriver(ctx context.Context, staged *nativecapsule.Staged, storage nativezfs.Birth, egress nativeegress.Birth, spec PolicySpec, budgets nativezfs.CategoryBudgets, quotaHelperSHA string, approver [ed25519.PublicKeySize]byte) (stagedQualificationDriver, ResourcePlan, error) {
	none := stagedQualificationDriver{}
	if ctx == nil || ctx.Err() != nil || staged == nil || !hash(quotaHelperSHA) ||
		approver == ([ed25519.PublicKeySize]byte{}) {
		return none, ResourcePlan{}, ErrNative
	}
	if _, bounded := ctx.Deadline(); !bounded || staged.CheckPausedAnchoredQualification(ctx, spec.LauncherSHA256, storage, egress) != nil {
		return none, ResourcePlan{}, ErrNative
	}
	rec := storage.Record()
	budgets.Categories = maps.Clone(budgets.Categories)
	if nativezfs.ValidateCategoryBudgets(rec.QuotaBytes, budgets) != nil {
		return none, ResourcePlan{}, ErrPolicy
	}
	policy, plan, err := compileCapsuleQualificationPlan(spec, rec, egress.Policy())
	if err != nil {
		return none, ResourcePlan{}, err
	}
	if ctx.Err() != nil {
		return none, ResourcePlan{}, ErrNative
	}
	return stagedQualificationDriver{state: &stagedQualificationState{
		ctx: ctx, staged: staged, storage: storage, egress: egress, policy: policy, budgets: budgets,
		quotaHelperSHA: quotaHelperSHA, planDigest: plan.Digest(), approver: approver,
	}}, plan, nil
}

func stagedQualificationApprovalMessage(digest string) []byte {
	return []byte(disposableCapsuleApprovalDomain + digest)
}

func (s *stagedQualificationState) verifiesPlanApproval(signature [ed25519.SignatureSize]byte) bool {
	return s != nil && hash(s.planDigest) && s.approver != ([ed25519.PublicKeySize]byte{}) &&
		ed25519.Verify(s.approver[:], stagedQualificationApprovalMessage(s.planDigest), signature[:])
}

func (p stagedQualificationDriver) takeSignedPlanApproval(signature [ed25519.SignatureSize]byte) (*stagedQualificationState, error) {
	s := p.state
	if s == nil || !s.spent.CompareAndSwap(false, true) || s.ctx == nil || s.ctx.Err() != nil {
		return nil, ErrNative
	}
	if !s.verifiesPlanApproval(signature) {
		return nil, ErrPolicy
	}
	return s, nil
}

// finish receives only a detached signature from the already pinned approver.
// Neither the approval nor this method can change the birth or approved plan.
// It leaves reference cleanup and retained evidence with the original caller
// and never exposes a Client, Running, listener or deployment permission.
func (p stagedQualificationDriver) finish(signature [ed25519.SignatureSize]byte) error {
	s, err := p.takeSignedPlanApproval(signature)
	if err != nil {
		return err
	}
	if s.staged == nil || s.staged.CheckPausedAnchoredQualification(s.ctx, s.policy.spec.LauncherSHA256, s.storage, s.egress) != nil {
		return ErrNative
	}
	running, err := s.staged.Finish(s.ctx, s.storage, s.policy.spec.NativeSHA256, s.quotaHelperSHA, s.egress)
	if err != nil {
		return ErrNative
	}
	next, plan, err := prepareCapsuleQualification(s.ctx, running, s.policy.spec, s.egress, s.budgets)
	if err != nil {
		return err
	}
	if plan.Digest() != s.planDigest {
		return ErrPolicy
	}
	return next.finish(s.planDigest)
}
