//go:build linux

package nativeapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

func TestCapsuleConstructorRejectsFabricatedAuthority(t *testing.T) {
	p := resourcePolicy(t, nil)
	for _, r := range []*nativecapsule.Running{nil, {}, new(nativecapsule.Running)} {
		if c, e := NewCapsule(context.Background(), r, p); e == nil || c != nil {
			t.Fatal("fabricated capsule accepted")
		}
	}
}
func TestCapsuleDoesNotOpenAllocationBoundary(t *testing.T) {
	c := &Client{capsule: new(nativecapsule.Running)}
	if c.CheckBoundary(context.Background()) == nil {
		t.Fatal("unqualified capsule granted authority")
	}
}

func TestCapsuleCreateRefusesBeforeTransportWithoutStartupAuthority(t *testing.T) {
	policy, allocation := fixturePolicy(t)
	prepared, err := policy.Compile(allocation, "fixture bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{policy: policy, capsule: new(nativecapsule.Running), http: &http.Client{
		Transport: operationObservationFixtureTransport(func(*http.Request) (*http.Response, error) {
			t.Fatal("unsealed startup reached the daemon transport")
			return nil, ErrNative
		}),
	}}
	if _, err := client.CreateStopped(t.Context(), prepared); err == nil {
		t.Fatal("CREATE started without kernel-backed confinement")
	}
}
