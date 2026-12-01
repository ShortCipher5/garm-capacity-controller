//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestDisposableOwnerFixtureUnavailableWithoutApprovalOrAuthenticInputs(t *testing.T) {
	for _, optIn := range []string{"", "true", "approved-isolated-host"} {
		if f, err := openDisposableOwnerFixture(context.Background(), optIn, disposableOwnerFixtureInputs{}); f != nil || !errors.Is(err, errDisposableOwnerFixtureUnavailable) {
			t.Fatal("missing authentic fixture dependencies entered owner path", optIn, err)
		}
	}
	var missing *disposableOwnerFixture
	err := missing.qualifyOriginal(context.Background(), strings.Repeat("a", 32), 1, func(context.Context, demandrepair.JobLifecycleObservation) error {
		t.Fatal("missing local fixture invoked external callback")
		return nil
	})
	if !errors.Is(err, errDisposableOwnerFixtureUnavailable) {
		t.Fatal("missing fixture not reported", err)
	}
}
