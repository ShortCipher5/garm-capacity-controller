//go:build linux

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

func TestPrepareObserverPressureSourcesStaysDormantWithoutReview(t *testing.T) {
	var keyCalls atomic.Int32
	resolve := func(context.Context, string) (ssh.Signer, error) {
		keyCalls.Add(1)
		return nil, sshinventory.ErrInventory
	}
	east := observerPressureFixture(t, "east", "192.0.2.10", 10)
	west := observerPressureFixture(t, "west", "192.0.2.11", 20)
	set, err := prepareObserverPressureSources([]observerPressureCohort{west, east}, nil, nil, resolve)
	if err != nil || set == nil || set.runtime == nil {
		t.Fatalf("refused valid dormant sources: %v", err)
	}
	a, b := set.reviews["east"], set.reviews["west"]
	if len(set.reviews) != 2 || a == nil || b == nil || a == b || set.runtime.started.Load() {
		t.Fatal("preparation lost the distinct host review objects or started supervision")
	}
	for _, host := range []string{"east", "west", "foreign"} {
		for _, p := range []*enrolledmonitoring.Projection{a, b} {
			if current, err := p.Current(t.Context(), host); !errors.Is(err, enrolledmonitoring.ErrUnavailable) ||
				current != (enrolledmonitoring.Review{}) {
				t.Fatal("construction minted an available review")
			}
		}
	}
	rows := set.runtime.dashboard.Snapshot(t.Context())
	if len(rows) != 2 || rows[0].Host != "east" || rows[1].Host != "west" {
		t.Fatal("dormant projection changed exact host labels")
	}
	for _, row := range rows {
		if row.Status != "unavailable" || row.LastObservedAt != nil || row.SampleExpiresAt != nil ||
			row.SampleRemainingMS != 0 || row.Readings != nil {
			t.Fatal("dormant source appeared ready or exposed a reading")
		}
	}
	if keyCalls.Load() != 0 {
		t.Fatal("setup or passive display attempted credential resolution")
	}
}

func TestPrepareObserverPressureSourcesRejectsMissingAndForeignBinding(t *testing.T) {
	assertRefused := func(cohorts []observerPressureCohort, reserved []string, resolve sshinventory.KeyResolver) {
		t.Helper()
		if set, err := prepareObserverPressureSources(cohorts, reserved, nil, resolve); set != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("invalid composition returned a partially prepared source")
		}
	}
	if empty, err := prepareObserverPressureSources(nil, nil, nil, nil); err != nil || empty != nil {
		t.Fatal("empty configuration changed the default observer")
	}
	resolve := func(context.Context, string) (ssh.Signer, error) {
		t.Error("invalid composition reached credential resolution")
		return nil, sshinventory.ErrInventory
	}
	a := observerPressureFixture(t, "east", "192.0.2.10", 10)
	b := observerPressureFixture(t, "west", "192.0.2.11", 20)
	assertRefused([]observerPressureCohort{a}, nil, nil)
	assertRefused([]observerPressureCohort{a}, []string{a.transport.Pins.ClientSPKISHA256}, resolve)
	foreign := b
	foreign.monitoring.Enrollment.HostID = a.host
	assertRefused([]observerPressureCohort{a, foreign}, nil, resolve)
	foreign = b
	foreign.transport = a.transport
	assertRefused([]observerPressureCohort{a, foreign}, nil, resolve)
}

func TestPrepareObserverPressureHistoryRemainsDormant(t *testing.T) {
	resolve := func(context.Context, string) (ssh.Signer, error) {
		t.Error("dormant history attempted credential resolution")
		return nil, sshinventory.ErrInventory
	}
	cohort := observerPressureFixture(t, "east", "192.0.2.10", 10)
	set, err := prepareObserverPressureSources([]observerPressureCohort{cohort}, nil, nil, resolve)
	if err != nil || set == nil || set.history != nil {
		t.Fatal("history is not off by default")
	}
	set, err = prepareObserverPressureSourcesWithHistory([]observerPressureCohort{cohort}, nil, nil, resolve,
		func(context.Context, string) (enrolledmonitoring.Enrollment, uint64, error) {
			t.Fatal("preparation called the roster")
			return enrolledmonitoring.Enrollment{}, 0, nil
		}, map[string]uint64{"east": 7})
	if err != nil || set == nil || set.history == nil || set.runtime.started.Load() {
		t.Fatalf("opt-in preparation not dormant: %v", err)
	}
}
