//go:build linux && guardedqualification

package nativeapi

import (
	"context"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeenforcement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"testing"
	"time"
)

func TestGuardedCapsuleReadbackAcrossNativePeer(t *testing.T) {
	h := func(s string) string { return nativeidentity.Fingerprint([]byte(s)) }
	labels := []string{"buckets", "containers", "custom", "images", "virtual-machines", "deleted/buckets", "deleted/containers", "deleted/custom", "deleted/images", "deleted/virtual-machines"}
	for _, mode := range []string{"exact", "prior-root", "device-changed", "egress-changed", "post-limits", "post-category", "without-seal", "unreadable-after", "replaced-peer", "socket-gone", "canceled-after", "nonpartitioned-policy", "fresh-key-but-other-scope"} {
		t.Run(mode, func(t *testing.T) {
			budget := nativezfs.CategoryBudgets{Runtime: 8, Categories: map[string]int64{}}
			for _, name := range labels {
				budget.Categories[name] = 1
			}
			limits := nativeenforcement.Limits{MemoryBytes: 1024, Tasks: 512, CPUMilli: 1000, DiskBytes: 2048}
			lim, _ := nativeenforcement.DigestLimits(limits)
			spec := PolicySpec{Version: PartitionPolicyVersion, DomainID: h("domain"), NativeSHA256: h("daemon"), LauncherSHA256: h("launcher"), EgressDigest: h("egress")}
			id := Identity{domain: spec.DomainID, key: h("key"), origin: h("origin"), scope: h("scope"), server: "fixture", version: NativeVersion, observed: time.Now()}
			pin := GuardedCapsulePins{id.domain, h("policy"), id.key, id.origin, id.scope, h("img"), h("dev"), h("egress"), lim, sealedBudgetDigest(budget)}
			snapshot := capsuleSample{id.domain, pin.Policy, spec.NativeSHA256, spec.LauncherSHA256, spec.EgressDigest, budget, nativeenforcement.Descriptor{CapsuleBirthID: id.domain, RootImageSHA256: pin.RootImage, DeviceProgramSHA256: pin.Device, EgressPolicySHA256: pin.Egress, Limits: limits, LimitsDigest: lim}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "nonpartitioned-policy" {
				spec.Version = ProtectedPolicyVersion
			}
			reads := 0
			got, e := guardedReadback(ctx, pin, spec, func() (capsuleSample, error) {
				reads++
				x := snapshot
				if mode == "prior-root" {
					x.descriptor.RootImageSHA256 = h("old")
				}
				if reads == 2 {
					switch mode {
					case "device-changed":
						x.descriptor.DeviceProgramSHA256 = h("new")
					case "egress-changed":
						x.egress = h("new")
					case "post-limits":
						x.descriptor.Limits.Tasks++
					case "post-category":
						x.sealed.Categories["images"]++
					case "without-seal":
						x.sealed = nativezfs.CategoryBudgets{}
					case "unreadable-after":
						return capsuleSample{}, errors.New("scope unavailable")
					case "canceled-after":
						cancel()
					}
				}
				return x, nil
			}, func() (Identity, error) {
				if mode == "replaced-peer" {
					id.key = h("other")
				}
				if mode == "socket-gone" {
					return Identity{}, errors.New("socket unavailable")
				}
				if mode == "fresh-key-but-other-scope" {
					id.scope = h("scope2")
				}
				return id, nil
			})
			if (e == nil) != (mode == "exact") || got.Valid() != (mode == "exact") {
				t.Fatalf("incorrect readback: %v", e)
			}
			if mode == "exact" && reads != 2 {
				t.Fatal("missing surrounding checks")
			}
		})
	}
	c := &Client{capsule: new(nativecapsule.Running)}
	if _, err := c.ObserveGuardedCapsule(context.Background(), GuardedCapsulePins{}); err == nil || c.CheckBoundary(context.Background()) == nil {
		t.Fatal("fabricated capsule observation or mutation")
	}
}
