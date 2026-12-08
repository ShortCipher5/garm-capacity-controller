//go:build linux

package jobobserver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestSetExactUsageCompletionHookValidationAndLifecycle(t *testing.T) {
	var nilSvc *Service
	if err := nilSvc.SetExactUsageCompletionHook(t.Context(), func(ExactCompletionUsageEvent) bool { return false }); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("nil service accepted hook: %v", err)
	}

	// Legacy non-exact observer (exactGitHub == nil) must refuse exact usage hook.
	legacy := &Service{}
	if err := legacy.SetExactUsageCompletionHook(t.Context(), func(ExactCompletionUsageEvent) bool { return false }); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("legacy non-exact observer accepted hook: %v", err)
	}

	// Strict observer with exactGitHub accepts hook, refuses nil hook or canceled ctx.
	strict := &Service{exactGitHub: &demandrepair.CIHealthSource{}}
	if err := strict.SetExactUsageCompletionHook(t.Context(), nil); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("nil hook accepted: %v", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := strict.SetExactUsageCompletionHook(canceled, func(ExactCompletionUsageEvent) bool { return false }); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("canceled lifecycle accepted: %v", err)
	}

	var called atomic.Int32
	if err := strict.SetExactUsageCompletionHook(t.Context(), func(ExactCompletionUsageEvent) bool {
		called.Add(1)
		return false
	}); err != nil {
		t.Fatalf("valid hook rejected: %v", err)
	}
	// Missing active registration must not emit completion and must still call cancel.
	var canceledReceipt atomic.Bool
	strict.emitExactCompletionForUsage(demandrepair.Repository{}, admission.NativeRunnerBinding{PermitID: "permit-1"}, Owner{}, demandrepair.ExactRunnerCompletionResolution{}, t.Context(), func() {
		canceledReceipt.Store(true)
	})
	if called.Load() != 0 || !canceledReceipt.Load() {
		t.Fatalf("invalid/unregistered completion emitted or leaked receipt cancel: called=%d canceled=%v", called.Load(), canceledReceipt.Load())
	}

	strict.CloseUsageBridge()
	if strict.usage != nil {
		t.Fatal("CloseUsageBridge left tracker attached")
	}
}
