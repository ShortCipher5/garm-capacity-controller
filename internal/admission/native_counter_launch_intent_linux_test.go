package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

func TestCounterLaunchMatchesOnlyExactBootstrapAndRegistration(t *testing.T) {
	start := time.Now().UTC()
	digest := strings.Repeat("a", 64)
	f := nativeapi.ProtectedLaunchFacts{ResourceID: "owned", ManifestSHA256: digest, RunnerAgentID: 81, NativeName: "original", PolicyDigest: "policy", DomainID: "domain", BootID: "boot", StartTicks: 42, CgroupDevice: 0, CgroupInode: 815, IntentAt: start.Add(time.Second), ReadAt: start.Add(2 * time.Second)}
	b := NativeRunnerBinding{ResourceID: "owned", DomainID: "domain", PolicyDigest: "policy", BoundAt: start.Add(-time.Second)}
	b.Runner.RunnerID = 81
	b.Instance.AgentID = 81
	b.Instance.Name = "original"
	if !counterLaunchMatches(f, b, "original", digest, start) {
		t.Fatal("exact positive identities did not join")
	}
	for k, bend := range map[string]func(*nativeapi.ProtectedLaunchFacts){
		"replacement":           func(x *nativeapi.ProtectedLaunchFacts) { x.ResourceID = "replacement" },
		"different digest":      func(x *nativeapi.ProtectedLaunchFacts) { x.ManifestSHA256 = strings.Repeat("c", 64) },
		"another registration":  func(x *nativeapi.ProtectedLaunchFacts) { x.RunnerAgentID++ },
		"another domain":        func(x *nativeapi.ProtectedLaunchFacts) { x.DomainID = "another" },
		"another policy":        func(x *nativeapi.ProtectedLaunchFacts) { x.PolicyDigest = "another" },
		"replacement name":      func(x *nativeapi.ProtectedLaunchFacts) { x.NativeName = "replacement" },
		"missing cgroup inode":  func(x *nativeapi.ProtectedLaunchFacts) { x.CgroupInode = 0 },
		"missing process epoch": func(x *nativeapi.ProtectedLaunchFacts) { x.StartTicks = 0 },
		"startup before start":  func(x *nativeapi.ProtectedLaunchFacts) { x.IntentAt = start.Add(-time.Nanosecond) },
		"future intent":         func(x *nativeapi.ProtectedLaunchFacts) { x.IntentAt = x.ReadAt.Add(time.Nanosecond) },
	} {
		t.Run(k, func(t *testing.T) {
			got := f
			bend(&got)
			if counterLaunchMatches(got, b, "original", digest, start) {
				t.Fatal("incompatible record matched")
			}
		})
	}
}

func TestCounterLaunchAcceptsNoSyntheticObservation(t *testing.T) {
	ctx := context.Background()
	s := &SQLiteStore{}
	for _, r := range []NativeCounterRegistration{{}, {state: &counterRegistrationState{ctx: ctx, store: s}}} {
		o, err := s.CorroborateCounterLaunch(ctx, r, nativeapi.ProtectedLaunchObservation{})
		if _, ok := o.Facts(); ok || !errors.Is(err, ErrNativeJob) {
			t.Fatal("unminted observation accepted")
		}
	}
}
