package nativecontrol

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// DirWriteAttempt identifies a canonical owner write. The request key selects
// the one-attempt journal slot. Allocation changes, a new owner generation,
// or repeated approvals cannot make that same write available again.
type DirWriteAttempt struct {
	Allocation    nativeidentity.DirAllocation
	PreStart      nativeidentity.DirPreStart
	Incarnation   nativeidentity.DirIncarnation
	Claim         string
	DispatchHash  string
	JobFence      string
	NamespaceExit string
	Phase         string
}

// DirWritePreflight obtains the required current authority for this exact
// operation. CREATE requires a current, independently signed headroom sample
// bound to the writer authorization. CREATE/START require an independent
// storage lease. The native owner must also verify the drain and canonical
// claim before dispatching STOP or DELETE.
type DirWritePreflight func(context.Context, DirWriteAttempt) (nativeidentity.DirWriteAuthorization, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error)

func dirWriteSpend(attempt DirWriteAttempt, head writeranchor.Head) (writeranchor.RetirementSpend, string, error) {
	a := attempt.Allocation
	if !a.Valid() || !hash(attempt.Claim) || !hash(attempt.DispatchHash) {
		return writeranchor.RetirementSpend{}, "", ErrControl
	}
	original := a.Digest()
	switch attempt.Phase {
	case "create":
		if attempt.PreStart != (nativeidentity.DirPreStart{}) || attempt.Incarnation != (nativeidentity.DirIncarnation{}) {
			return writeranchor.RetirementSpend{}, "", ErrControl
		}
	case "bootstrap", "start":
		if !attempt.PreStart.Valid() || attempt.PreStart.Allocation != a || attempt.Incarnation != (nativeidentity.DirIncarnation{}) {
			return writeranchor.RetirementSpend{}, "", ErrControl
		}
		original = attempt.PreStart.Digest()
	case "stop", "delete":
		if !attempt.Incarnation.Valid() || attempt.Incarnation.PreStart != attempt.PreStart || attempt.PreStart.Allocation != a {
			return writeranchor.RetirementSpend{}, "", ErrControl
		}
		original = attempt.Incarnation.Digest()
	default:
		return writeranchor.RetirementSpend{}, "", ErrControl
	}
	return writeranchor.RetirementSpend{
		ExpectedHead: head, Generation: a.OwnerIncarnation,
		Allocation:  retirementCommitment("native-dir-write-allocation/v1", a.RequestKey, attempt.Phase),
		Incarnation: retirementCommitment("native-dir-write-attempt/v1", original, attempt.Claim, attempt.DispatchHash),
	}, original, nil
}

// DispatchGuardedDirWrite spends through the standalone retained custodian,
// then rechecks the exact authority. A lost spend acknowledgment or lost
// native response is a hold. The callback is invoked at most once and only
// when this caller received the terminal acknowledgment of the spend.
func DispatchGuardedDirWrite(ctx context.Context, custodian *writeranchor.RetirementClient, head writeranchor.Head, attempt DirWriteAttempt,
	preflight DirWritePreflight, dispatch func(context.Context) error) (writeranchor.Head, error) {
	if custodian == nil {
		return writeranchor.Head{}, ErrControl
	}
	return dispatchDirWrite(ctx, custodian.Spend, head, attempt, preflight, dispatch)
}

func dispatchDirWrite(ctx context.Context, spend func(context.Context, writeranchor.RetirementSpend) (writeranchor.Head, error), head writeranchor.Head,
	attempt DirWriteAttempt, preflight DirWritePreflight, dispatch func(context.Context) error) (writeranchor.Head, error) {
	if ctx == nil || ctx.Err() != nil || preflight == nil || dispatch == nil {
		return writeranchor.Head{}, ErrControl
	}
	req, original, err := dirWriteSpend(attempt, head)
	if err != nil {
		return writeranchor.Head{}, err
	}
	check := func() time.Time {
		authority, lease, headroom, err := preflight(ctx, attempt)
		now := time.Now()
		if err != nil || ctx.Err() != nil || !authority.Permits(attempt.Phase, original, attempt.Claim, attempt.DispatchHash, headroom.Digest(), attempt.JobFence, attempt.NamespaceExit, now) {
			return time.Time{}
		}
		switch attempt.Phase {
		case "create":
			available, _, current := headroom.Current(attempt.Allocation, now)
			if !current || available == 0 || !headroom.SameCustodyChallenge(lease) || !authority.IndependentOf(lease) || !lease.PermitsCreate(attempt.Allocation, now) {
				return time.Time{}
			}
		case "bootstrap", "start":
			if !authority.IndependentOf(lease) || !lease.PermitsStart(attempt.PreStart, now) {
				return time.Time{}
			}
		}
		return authority.DispatchDeadline(lease, headroom)
	}
	if check().IsZero() {
		return writeranchor.Head{}, ErrControl
	}
	next, err := spend(ctx, req)
	if err != nil {
		return writeranchor.Head{}, err
	}
	deadline := check()
	if deadline.IsZero() {
		return next, ErrControl
	}
	dispatchCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if dispatchCtx.Err() != nil {
		return next, ErrControl
	}
	return next, dispatch(dispatchCtx)
}
