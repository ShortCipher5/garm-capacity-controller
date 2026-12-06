//go:build linux

package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestVerifyInstalledRetirementCustodyRejectsNonActiveFacades(t *testing.T) {
	for _, f := range []*NativeStock{nil, {}, {guarded: true}, {guarded: true, activeWriter: true}} {
		if err := f.VerifyInstalledRetirementCustody(context.Background()); !errors.Is(err, ErrPolicy) {
			t.Fatalf("offline or missing authority qualified: %v", err)
		}
	}
}

func TestRetirementCustodyHostsRejectsMissingCurrentPool(t *testing.T) {
	f := &NativeStock{pools: map[string]nativeStockPool{"selected": {}}}
	if got, err := f.retirementCustodyHosts(map[string]admission.BrokerPoolProfile{"unrelated": {Sequence: 1}}); got != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("unrelated pool qualified: %v, %v", got, err)
	}
}
