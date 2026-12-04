//go:build linux

package nativecontroller

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const guardedCustodianEpochDomain = "garm-guarded-owner-custodian-checkpoint/v1\x00"

type ownerEpochInitFailure uint8

const (
	ownerEpochLookupFailed ownerEpochInitFailure = iota + 1
	ownerEpochChallengeFailed
	ownerEpochCustodianFailed
	ownerEpochLedgerBindFailed
	ownerEpochRecheckFailed
)

func (f ownerEpochInitFailure) String() string {
	switch f {
	case ownerEpochLookupFailed:
		return "ledger-lookup"
	case ownerEpochChallengeFailed:
		return "owner-challenge"
	case ownerEpochCustodianFailed:
		return "custodian-check"
	case ownerEpochLedgerBindFailed:
		return "ledger-bind"
	case ownerEpochRecheckFailed:
		return "owner-recheck"
	default:
		return "not-reached"
	}
}

// Only package-local model tests install this observer. The coordinator reports
// a fixed stage on failure, never endpoint, credentials, or live response data.
// Every caller still receives the exact ErrUnknown sentinel.
type ownerEpochInitTraceKey struct{}

func ownerEpochInitUnknown(ctx context.Context, failure ownerEpochInitFailure) error {
	if trace, ok := ctx.Value(ownerEpochInitTraceKey{}).(*ownerEpochInitFailure); ok && trace != nil {
		*trace = failure
	}
	return ErrUnknown
}

type CustodianFence struct {
	Client        *writeranchor.Client
	Binding       writeranchor.Binding
	ExpectedEpoch uint64
	Checkpoint    string
}

// NewGuarded constructs a Coordinator that requires an explicit, live CSPRNG
// owner epoch anchored in the durable Tier 1 ledger (and optional external
// writeranchor custodian). On controller restart, NewGuarded reconnects only if
// the live owner answers a fresh challenge with the exact persisted
// OwnerIncarnation and OwnerScopeSHA256; a replacement or restored owner never
// inherits write authority and leaves all existing reservations charged.
func NewGuarded(ctx context.Context, c Configuration) (*Coordinator, error) {
	c.RequireOwnerEpoch = true
	return New(ctx, c)
}

func GuardedCustodianCheckpoint(scopeSHA256, incarnation string, binding writeranchor.Binding, epoch uint64, domainSequence int64) (string, error) {
	if !hash(scopeSHA256) || !hash(incarnation) || !hash(binding.Authority) || !hash(binding.Scope) || !hash(binding.Lineage) ||
		epoch == 0 || epoch > 1<<53-1 || domainSequence <= 0 {
		return "", ErrConfiguration
	}
	h := sha256.New()
	_, _ = h.Write([]byte(guardedCustodianEpochDomain))
	for _, field := range []string{scopeSHA256, incarnation, binding.Authority, binding.Scope, binding.Lineage} {
		raw, _ := hex.DecodeString(field)
		_, _ = h.Write(raw)
	}
	var seq [16]byte
	binary.BigEndian.PutUint64(seq[:8], epoch)
	binary.BigEndian.PutUint64(seq[8:], uint64(domainSequence))
	_, _ = h.Write(seq[:])
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *Coordinator) bindOrVerifyOwnerEpoch(ctx context.Context, fence *CustodianFence) error {
	if c == nil || c.store == nil || ctx == nil || ctx.Err() != nil {
		return ErrConfiguration
	}
	if storeRefusedForNative(c.store) {
		return ErrUnqualified
	}
	if err := c.store.CheckGuardedStockTier1Journal(ctx); err != nil {
		return ErrConfiguration
	}
	probe := c.owner
	existing, err := c.store.LookupNativeOwnerEpoch(ctx, c.binding.Sequence)
	hasExisting := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, admission.ErrNativeOwnerFence) {
		return ownerEpochInitUnknown(ctx, ownerEpochLookupFailed)
	}
	// Look up via read transaction specifically distinguishing absent vs mismatch.
	if hasExisting {
		probe.ExpectedOwnerEpoch = existing.OwnerIncarnation
		probe.ExpectedOwnerScope = existing.OwnerScopeSHA256
	}
	var pin admission.OwnerCustodianPin
	if fence != nil {
		if fence.Client == nil || fence.ExpectedEpoch == 0 {
			return ErrConfiguration
		}
		pin = admission.OwnerCustodianPin{
			Authority: fence.Binding.Authority,
			Scope:     fence.Binding.Scope,
			Lineage:   fence.Binding.Lineage,
			Epoch:     fence.ExpectedEpoch,
		}
	}
	observed, err := nativeidentity.ObserveOwnerEpoch(ctx, probe)
	if err != nil || !observed.Valid() {
		return ownerEpochInitUnknown(ctx, ownerEpochChallengeFailed)
	}
	live := observed.Record()
	var checkpoint string
	if fence != nil {
		checkpoint = fence.Checkpoint
		if checkpoint == "" {
			var ce error
			checkpoint, ce = GuardedCustodianCheckpoint(live.ScopeSHA256, live.Incarnation, fence.Binding, fence.ExpectedEpoch, c.binding.Sequence)
			if ce != nil {
				return ErrConfiguration
			}
		}
		if err := fence.Client.Verify(ctx, fence.Binding.Lineage, checkpoint); err != nil {
			return ownerEpochInitUnknown(ctx, ownerEpochCustodianFailed)
		}
	}
	bound, err := c.store.BindOrVerifyNativeOwnerEpoch(ctx, c.binding.Sequence, observed, pin)
	if err != nil {
		return ownerEpochInitUnknown(ctx, ownerEpochLedgerBindFailed)
	}
	if fence != nil {
		recheckCfg := probe
		recheckCfg.ExpectedOwnerEpoch = bound.OwnerIncarnation
		recheckCfg.ExpectedOwnerScope = bound.OwnerScopeSHA256
		rechecked, err := nativeidentity.ObserveOwnerEpoch(ctx, recheckCfg)
		if err != nil || !rechecked.Valid() || rechecked.Record().Incarnation != bound.OwnerIncarnation || rechecked.Record().ScopeSHA256 != bound.OwnerScopeSHA256 {
			return ownerEpochInitUnknown(ctx, ownerEpochRecheckFailed)
		}
		if err := fence.Client.Verify(ctx, fence.Binding.Lineage, checkpoint); err != nil {
			return ownerEpochInitUnknown(ctx, ownerEpochCustodianFailed)
		}
	}
	c.owner.ExpectedOwnerEpoch = bound.OwnerIncarnation
	c.owner.ExpectedOwnerScope = bound.OwnerScopeSHA256
	c.ownerEpoch = &bound
	c.custodian = fence
	return nil
}

// BoundOwnerEpoch returns a copy of the verified owner epoch binding when active.
func (c *Coordinator) BoundOwnerEpoch() (admission.NativeOwnerEpochBinding, bool) {
	if c == nil || c.ownerEpoch == nil {
		return admission.NativeOwnerEpochBinding{}, false
	}
	return *c.ownerEpoch, true
}

func (c *Coordinator) verifyCustodianReadOnly(ctx context.Context) error {
	if c == nil || c.custodian == nil {
		return nil
	}
	if c.custodian.Client == nil || c.custodian.ExpectedEpoch == 0 || c.ownerEpoch == nil {
		return admission.ErrNativeOwnerFence
	}
	checkpoint := c.custodian.Checkpoint
	if checkpoint == "" {
		var err error
		checkpoint, err = GuardedCustodianCheckpoint(c.ownerEpoch.OwnerScopeSHA256, c.ownerEpoch.OwnerIncarnation, c.custodian.Binding, c.custodian.ExpectedEpoch, c.binding.Sequence)
		if err != nil {
			return admission.ErrNativeOwnerFence
		}
	}
	if err := c.custodian.Client.Verify(ctx, c.custodian.Binding.Lineage, checkpoint); err != nil {
		return admission.ErrNativeOwnerFence
	}
	return nil
}

// VerifyOwnerReconnect re-verifies live challenge-bound owner continuity against
// the durable ledger binding (and optional external custodian). If the owner,
// socket or Incus daemon became unavailable, stale, replaced or restored, it
// fails closed with admission.ErrNativeOwnerFence and leaves all reservations charged.
func (c *Coordinator) VerifyOwnerReconnect(ctx context.Context) (admission.NativeOwnerEpochBinding, error) {
	if c == nil || c.store == nil || c.ownerEpoch == nil {
		return admission.NativeOwnerEpochBinding{}, admission.ErrNativeOwnerFence
	}
	if err := c.bindOrVerifyOwnerEpoch(ctx, c.custodian); err != nil {
		return admission.NativeOwnerEpochBinding{}, admission.ErrNativeOwnerFence
	}
	return *c.ownerEpoch, nil
}
