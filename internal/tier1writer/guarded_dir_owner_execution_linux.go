//go:build linux

package tier1writer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// GuardedDirLeaseSource supplies a current challenge and permit from the
// independent host exclusion authority. The native owner has no signing key
// for exclusion and cannot bootstrap its own permits.
type GuardedDirLeaseSource func(context.Context, nativeidentity.DirAllocation, *nativeidentity.DirPreStart) (dircustody.LeaseRequest, error)

// GuardedDirGenerationFence is maintained outside the writer restore domain.
// WithCurrent prevents promotion while the synchronous original dispatch
// runs. Historical observation and original retirement can use older scopes.
type GuardedDirGenerationFence interface {
	VerifyCurrent(context.Context, nativeidentity.DirAllocation) error
	WithCurrent(context.Context, nativeidentity.DirAllocation, func(context.Context) error) error
}

type GuardedDirNativeOwnerConfig struct {
	Allocation          nativeidentity.DirAllocation
	Paths               remotedisktelemetry.GuardedDirPaths
	Native              *nativeapi.GuardedDirClient
	Writer              *Client
	Keeper              *writeranchor.RetirementClient
	Head                writeranchor.Head
	WriterKey           ed25519.PublicKey
	StorageKey          ed25519.PublicKey
	OwnerKey            ed25519.PrivateKey
	Lease               GuardedDirLeaseSource
	CurrentGeneration   GuardedDirGenerationFence
	Custody             *dircustody.Client
	Intake              GuardedDirIntakeEnforcer
	RetirementExclusion GuardedDirRetirementExclusion
	StockRegistration   func(context.Context, nativeidentity.DirStockRegistration) error
}

type GuardedDirNativeOwner struct {
	config     GuardedDirNativeOwnerConfig
	mu         sync.Mutex
	attempted  bool
	guest      nativeapi.GuardedDirGuest
	prepared   nativeapi.Prepared
	retirement dirOwnerRetirement
}

func NewGuardedDirNativeOwner(config GuardedDirNativeOwnerConfig) (*GuardedDirNativeOwner, error) {
	if !config.Allocation.Staged() || !config.Native.MatchesAllocation(config.Allocation) ||
		config.Writer == nil || config.Keeper == nil || config.Head.Epoch == 0 || !isHexLen(config.Head.CheckpointSHA256, 32) ||
		!config.Keeper.MatchesOwnerEnrollment(config.Allocation.OwnerIncarnation, config.Allocation.OwnerScopeSHA256) ||
		config.Lease == nil || config.CurrentGeneration == nil || !config.separateReceiptKeys() {
		return nil, ErrUnavailable
	}
	if config.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout &&
		(config.StockRegistration == nil || config.Intake == nil || config.Custody == nil || config.RetirementExclusion == nil) {
		return nil, ErrUnavailable
	}
	return &GuardedDirNativeOwner{config: config}, nil
}

func (c GuardedDirNativeOwnerConfig) separateReceiptKeys() bool {
	return len(c.OwnerKey) == ed25519.PrivateKeySize && len(c.WriterKey) == ed25519.PublicKeySize &&
		len(c.StorageKey) == ed25519.PublicKeySize && !c.WriterKey.Equal(c.StorageKey) &&
		!c.OwnerKey.Public().(ed25519.PublicKey).Equal(c.WriterKey) && !c.OwnerKey.Public().(ed25519.PublicKey).Equal(c.StorageKey)
}

func (o *GuardedDirNativeOwner) RegisterStock(ctx context.Context, request nativeidentity.DirStockRegistration) error {
	a := o.config.Allocation
	if a.StorageLayout != nativeidentity.DirCapsuleLayout || !request.Valid() || request.AllocationSHA256 != a.Digest() ||
		o.config.StockRegistration == nil {
		return ErrConflict
	}
	return o.config.CurrentGeneration.WithCurrent(ctx, a, func(ctx context.Context) error {
		return o.config.StockRegistration(ctx, request)
	})
}

func (o *GuardedDirNativeOwner) Prepare(ctx context.Context, a nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	if a != o.config.Allocation || o.config.CurrentGeneration.VerifyCurrent(ctx, a) != nil {
		return dircustody.LeaseRequest{}, ErrConflict
	}
	return o.config.Lease(ctx, a, nil)
}

func (o *GuardedDirNativeOwner) phase(ctx context.Context, generation uint64, pre *nativeidentity.DirPreStart, phase string) (
	admission.GuardedDirPhaseClaim, nativeidentity.DirWriteAuthorization, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	var claim admission.GuardedDirPhaseClaim
	var auth nativeidentity.DirWriteAuthorization
	var lease nativeidentity.DirCustodyLease
	var headroom nativeidentity.DirHeadroomEvidence
	a := o.config.Allocation
	if o.config.CurrentGeneration.VerifyCurrent(ctx, a) != nil {
		return claim, auth, lease, headroom, ErrConflict
	}
	in, err := o.config.Lease(ctx, a, pre)
	if err != nil || (pre == nil) != (in.PreStart == nil) || pre != nil && *pre != *in.PreStart {
		return claim, auth, lease, headroom, ErrConflict
	}
	request := GuardedDirCreateClaimRequest{Generation: generation, RequestKey: a.RequestKey, LeaseRequest: in}
	var reply GuardedDirCreateClaimResponse
	switch phase {
	case "create":
		reply, err = o.config.Writer.ClaimGuardedDirCreate(ctx, request)
	case "bootstrap":
		reply, err = o.config.Writer.ClaimGuardedDirBootstrap(ctx, request)
	case "start":
		reply, err = o.config.Writer.ClaimGuardedDirStart(ctx, request)
	default:
		return claim, auth, lease, headroom, ErrConflict
	}
	if err != nil {
		return claim, auth, lease, headroom, err
	}
	now := time.Now()
	raw, _ := json.Marshal(reply.Claim.Authority)
	auth, err = nativeidentity.VerifyDirWriteAuthorization(raw, o.config.WriterKey, in.Challenge, now)
	if err != nil {
		return claim, auth, lease, headroom, err
	}
	raw, _ = json.Marshal(reply.Storage.Lease)
	lease, err = nativeidentity.VerifyDirCustodyLease(raw, o.config.StorageKey, in.Challenge, now)
	if err != nil {
		return claim, auth, lease, headroom, err
	}
	if phase == "create" {
		raw, _ = json.Marshal(reply.Storage.Headroom)
		headroom, err = nativeidentity.VerifyDirHeadroom(raw, o.config.StorageKey, in.Challenge, now)
	}
	return reply.Claim, auth, lease, headroom, err
}

func (o *GuardedDirNativeOwner) preparePhase(ctx context.Context, generation uint64, a nativeidentity.DirAllocation, plan admission.ExecutionPlan,
	pre *nativeidentity.DirPreStart, phase string) (admission.GuardedDirPhaseClaim, nativecontrol.DirWriteAttempt, nativecontrol.DirWritePreflight, error) {
	if o.config.Native.CheckDispatchAttachment(ctx, plan.Execution.Name) != nil {
		return admission.GuardedDirPhaseClaim{}, nativecontrol.DirWriteAttempt{}, nil, ErrUnavailable
	}
	first, _, _, _, err := o.phase(ctx, generation, pre, phase)
	if err != nil || first.RequestKey != plan.Request.Key || first.NativeName != plan.Execution.Name {
		return first, nativecontrol.DirWriteAttempt{}, nil, ErrConflict
	}
	attempt := nativecontrol.DirWriteAttempt{Allocation: a, Phase: phase, Claim: first.Authority.Statement.ClaimSHA256, DispatchHash: first.Authority.Statement.DispatchSHA256}
	if pre != nil {
		if first.ParentClaim != pre.ParentClaim {
			return first, attempt, nil, ErrConflict
		}
		attempt.PreStart = *pre
	}
	verify := func(ctx context.Context, _ nativecontrol.DirWriteAttempt) (nativeidentity.DirWriteAuthorization, nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
		if o.config.Native.CheckDispatchAttachment(ctx, plan.Execution.Name) != nil {
			return nativeidentity.DirWriteAuthorization{}, nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, ErrUnavailable
		}
		fresh, auth, lease, headroom, err := o.phase(ctx, generation, pre, phase)
		if err == nil && (fresh.RequestKey != first.RequestKey || fresh.NativeName != first.NativeName || fresh.ParentClaim != first.ParentClaim) {
			err = ErrConflict
		}
		return auth, lease, headroom, err
	}
	return first, attempt, verify, nil
}

// Create consumes the existing writer-issued phases. Native uncertainty
// retains the on-disk write spends and the canonical charge.
func (o *GuardedDirNativeOwner) Create(ctx context.Context, generation uint64, a nativeidentity.DirAllocation,
	plan admission.ExecutionPlan, payload string) (nativeidentity.DirIncarnation, error) {
	var none nativeidentity.DirIncarnation
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.attempted || a != o.config.Allocation || plan.Request.Host != a.Host || plan.Request.Pool != a.GARMPoolID ||
		o.config.Keeper.VerifyRetainedCurrent(ctx, o.config.Head) != nil {
		return none, ErrConflict
	}
	var dispatched atomic.Bool
	var original nativeidentity.DirIncarnation
	err := o.config.CurrentGeneration.WithCurrent(ctx, a, func(gateContext context.Context) error {
		if gateContext == nil || gateContext.Err() != nil || ctx.Err() != nil || dispatched.Swap(true) {
			return ErrConflict
		}
		run, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(gateContext, cancel)
		defer stop()
		var err error
		original, err = o.createOriginal(run, generation, a, plan, payload)
		return err
	})
	if err != nil || !original.Valid() {
		return none, ErrUnavailable
	}
	return original, nil
}

func (o *GuardedDirNativeOwner) createOriginal(ctx context.Context, generation uint64, a nativeidentity.DirAllocation,
	plan admission.ExecutionPlan, payload string) (nativeidentity.DirIncarnation, error) {
	var none nativeidentity.DirIncarnation
	o.attempted = true
	e, r := plan.Execution, plan.Request.Resources
	p, err := o.config.Native.Prepare(nativeapi.Allocation{Controller: e.Controller, Host: a.Host, Pool: a.GARMPoolID,
		Name: e.Name, RequestKey: plan.Request.Key, CPU: r.CPU, RAM: r.RAM, Disk: r.Disk, Runners: r.Runners,
		Flavor: e.Flavor, Image: e.Image, Fingerprint: e.Fingerprint, Type: e.Type, Arch: e.Arch, Profiles: e.Profiles}, payload)
	if err != nil {
		return none, err
	}
	create, attempt, verify, err := o.preparePhase(ctx, generation, a, plan, nil, "create")
	if err != nil {
		return none, err
	}
	head, operation, err := nativecontrol.SubmitGuardedDirOwnerPhase(ctx, o.config.Native, o.config.Keeper, o.config.Head, attempt, p,
		nativeapi.GuardedDirGuest{}, nativeapi.DirNativeResult{}, verify)
	if err != nil {
		return none, err
	}
	operation, err = o.waitOperation(ctx, operation)
	if err != nil {
		return none, err
	}
	pre, err := o.config.Native.ObserveGuardedDirPreStart(ctx, p, operation, create.ParentClaim, attempt.Claim, o.config.Paths)
	if err != nil {
		return none, err
	}
	if _, err := o.config.Writer.RecordGuardedDirPreStart(ctx, generation, pre); err != nil {
		retained, recoveryErr := o.config.Writer.ReadGuardedDirPreStart(ctx, GuardedDirPreStartRequest{Generation: generation,
			RequestKey: a.RequestKey, ParentClaim: pre.ParentClaim, CreateClaim: pre.CreateClaim})
		if recoveryErr != nil || retained != pre {
			return none, err
		}
	}
	_, attempt, verify, err = o.preparePhase(ctx, generation, a, plan, &pre, "bootstrap")
	if err != nil {
		return none, err
	}
	head, files, err := nativecontrol.SubmitGuardedDirOwnerBootstrap(ctx, o.config.Native, o.config.Keeper, head, attempt, p, verify)
	if err != nil {
		return none, err
	}
	receipt, err := files.Attest(attempt.Claim, o.config.OwnerKey)
	if err != nil {
		return none, err
	}
	if _, err := o.config.Writer.RecordGuardedDirBootstrap(ctx, generation, a.RequestKey, receipt); err != nil {
		retained, recoveryErr := o.config.Writer.ReadGuardedDirBootstrap(ctx, GuardedDirBootstrapRetainedRequest{Generation: generation,
			RequestKey: a.RequestKey, ParentClaim: pre.ParentClaim, BootstrapClaim: attempt.Claim})
		if recoveryErr != nil || retained != receipt {
			return none, err
		}
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return none, err
	}
	_, attempt, verify, err = o.preparePhase(ctx, generation, a, plan, &pre, "start")
	if err != nil {
		return none, err
	}
	head, operation, err = nativecontrol.SubmitGuardedDirOwnerStart(ctx, o.config.Native, o.config.Keeper, head, attempt, p, raw,
		o.config.OwnerKey.Public().(ed25519.PublicKey), verify)
	if err != nil {
		return none, err
	}
	operation, err = o.waitOperation(ctx, operation)
	if err != nil {
		return none, err
	}
	guest, err := o.config.Native.ObserveGuardedDirStart(ctx, p, pre, operation, attempt.Claim)
	if err != nil {
		return none, err
	}
	o.guest, o.prepared, o.config.Head = guest, p, head
	if _, err := o.config.Writer.RecordGuardedDirStarted(ctx, generation, guest.Original()); err != nil {
		return none, err
	}
	return guest.Original(), nil
}

func (o *GuardedDirNativeOwner) waitOperation(ctx context.Context, op nativeapi.DirNativeResult) (nativeapi.DirNativeResult, error) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		current, err := o.config.Native.ObserveGuardedDirOperation(ctx, op)
		if err != nil || current.Outcome() == "failed" || ctx.Err() != nil {
			return nativeapi.DirNativeResult{}, ErrUnavailable
		}
		if current.Outcome() == "succeeded" {
			return current, nil
		}
		select {
		case <-ctx.Done():
			return nativeapi.DirNativeResult{}, ctx.Err()
		case <-t.C:
		}
	}
}

func (o *GuardedDirNativeOwner) Observe(ctx context.Context, original nativeidentity.DirIncarnation) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !original.Valid() || original != o.guest.Original() ||
		o.config.Keeper.VerifyRetainedCurrent(ctx, o.config.Head) != nil {
		return ErrConflict
	}
	return o.config.Native.VerifyGuardedDirRunning(ctx, o.prepared, o.guest)
}

// originalScope keeps the authenticated identity reachable for publication and
// storage readback after a terminal original's daemon has exited. No native
// operation, registration or replacement is authorized by the retained case.
func (o *GuardedDirNativeOwner) originalScope(ctx context.Context) bool {
	if o.config.Native.CheckScope(ctx) == nil {
		return true
	}
	// Writer callbacks made from Create or Retire cannot block on the owner.
	if !o.mu.TryLock() {
		return false
	}
	defer o.mu.Unlock()
	return o.config.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout &&
		o.retirement.exportExited && o.config.Keeper.VerifyRetainedCurrent(ctx, o.config.Head) == nil
}
