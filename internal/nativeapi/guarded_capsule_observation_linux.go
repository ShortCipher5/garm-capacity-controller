//go:build linux && guardedqualification

package nativeapi

import (
	"context"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeenforcement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"strings"
)

// GuardedCapsulePins are independent installation expectations, not a token.
// None of these values grant access to CheckBoundary, Start or another verb.
type GuardedCapsulePins struct{ Domain, Policy, NativeKey, Origin, Scope, RootImage, Device, Egress, Limits, Budgets string }

type capsuleSample struct {
	domain, policy, native, launcher, egress string
	sealed                                   nativezfs.CategoryBudgets
	descriptor                               nativeenforcement.Descriptor
}

func sealedBudgetDigest(b nativezfs.CategoryBudgets) string {
	if b.Runtime <= 0 || len(b.Categories) == 0 {
		return ""
	}
	for name, n := range b.Categories {
		if name == "" || n <= 0 {
			return ""
		}
	}
	raw, e := json.Marshal(b)
	if e != nil {
		return ""
	}
	return nativeidentity.Fingerprint(raw)
}
func (p GuardedCapsulePins) valid() bool {
	for _, v := range []string{p.Domain, p.Policy, p.NativeKey, p.Origin, p.Scope, p.RootImage, p.Device, p.Egress, p.Limits, p.Budgets} {
		if !hash(v) || v == strings.Repeat("0", 64) {
			return false
		}
	}
	return true
}
func matchesCapsuleSample(p GuardedCapsulePins, s capsuleSample, spec PolicySpec) bool {
	d := s.descriptor
	digest, e := nativeenforcement.DigestLimits(d.Limits)
	if !p.valid() || e != nil || digest != d.LimitsDigest || digest != p.Limits ||
		s.domain != p.Domain || d.CapsuleBirthID != p.Domain || s.policy != p.Policy ||
		spec.Version != PartitionPolicyVersion || spec.DomainID != s.domain ||
		!hash(s.native) || !hash(s.launcher) || spec.NativeSHA256 != s.native || spec.LauncherSHA256 != s.launcher ||
		s.egress != spec.EgressDigest || s.egress != p.Egress || d.EgressPolicySHA256 != p.Egress ||
		d.RootImageSHA256 != p.RootImage || d.DeviceProgramSHA256 != p.Device {
		return false
	}
	return nativezfs.ValidateCategoryBudgets(int64(d.Limits.DiskBytes), s.sealed) == nil && sealedBudgetDigest(s.sealed) == p.Budgets
}
func guardedReadback(ctx context.Context, p GuardedCapsulePins, spec PolicySpec, sample func() (capsuleSample, error), identity func() (Identity, error)) (Identity, error) {
	if ctx == nil || ctx.Err() != nil || !p.valid() {
		return Identity{}, ErrNative
	}
	before, e := sample()
	if e != nil || !matchesCapsuleSample(p, before, spec) {
		return Identity{}, ErrNative
	}
	id, e := identity()
	if e != nil || !id.Valid() || id.domain != p.Domain || id.key != p.NativeKey || id.origin != p.Origin || id.scope != p.Scope {
		return Identity{}, ErrNative
	}
	after, e := sample()
	if e != nil || ctx.Err() != nil || !matchesCapsuleSample(p, after, spec) {
		return Identity{}, ErrNative
	}
	return id, nil
}

// ObserveGuardedCapsule performs read-only, before/after checks against the
// original Running handle and socket. It is intentionally not CheckBoundary:
// inspection of a sealed capsule cannot authorize a native POST or DELETE.
func (c *Client) ObserveGuardedCapsule(ctx context.Context, p GuardedCapsulePins) (Identity, error) {
	if c == nil || c.capsule == nil || c.domain != nil || c.boundary != nil || c.http == nil || !c.identity.Valid() || !c.policy.Protected() {
		return Identity{}, ErrNative
	}
	r := c.capsule
	return guardedReadback(ctx, p, c.policy.spec, func() (capsuleSample, error) {
		// EnforcementSnapshot rechecks original pid/executable, namespaces, egress,
		// device, artifact and cgroup roots; StorageBudgets requires the actual
		// completed seal and fresh per-category storage readback (not just a limit).
		obs, e := r.EnforcementSnapshot(ctx)
		if e != nil {
			return capsuleSample{}, e
		}
		budgets, e := r.StorageBudgets(ctx)
		if e != nil {
			return capsuleSample{}, e
		}
		return capsuleSample{r.BirthID(), c.policy.Digest(), r.NativeSHA256(), r.LauncherSHA256(), r.EgressDigest(), budgets, obs}, nil
	}, func() (Identity, error) { return c.Identity(ctx) })
}
