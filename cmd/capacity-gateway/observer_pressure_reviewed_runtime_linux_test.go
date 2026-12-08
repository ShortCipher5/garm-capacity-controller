package main

import (
	"context"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

func TestReviewedObserverAddonUsesOnlyExactCurrentSource(t *testing.T) {
	if addon, err := newReviewedObserverPressureAddon(nil, nil); err != nil || addon != nil {
		t.Fatal("default startup gained a pressure owner")
	}
	runtime := &observerPressureRuntime{hosts: []string{"east"}, pollers: make([]observerview.PressurePoller, 1)}
	s := &observerPressureSources{runtime: runtime}
	refresh := func(context.Context) error {
		t.Fatal("addon construction called reviewer")
		return nil
	}
	frozen := &observerPressureReviewBindings{sources: s, refreshers: map[string]func(context.Context) error{"east": refresh}}
	if addon, err := newReviewedObserverPressureAddon(s, frozen); err != nil || addon == nil {
		t.Fatalf("refused matching roster: %v", err)
	}
	other := *s
	if addon, err := newReviewedObserverPressureAddon(&other, frozen); err == nil || addon != nil {
		t.Fatal("accepted another startup source with same host labels")
	}
	wrong := &observerPressureReviewBindings{sources: s, refreshers: map[string]func(context.Context) error{"west": refresh}}
	if addon, err := newReviewedObserverPressureAddon(s, wrong); err == nil || addon != nil {
		t.Fatal("accepted incorrect host binding")
	}
	h, err := hostpressurehistory.New(1, 120)
	if err != nil {
		t.Fatal(err)
	}
	s.history = h
	if addon, err := newReviewedObserverPressureAddon(s, frozen); err == nil || addon != nil {
		t.Fatal("current-only path enabled history")
	}
}
