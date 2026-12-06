//go:build linux

package gateway

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetirementCustodyHostProbesBoundedAndComplete(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const total = retirementCustodyProbeWorkers + 2
	hosts := []string{"a", "b", "c", "d", "e", "f"}
	if len(hosts) != total {
		t.Fatal("fixture must require more than one wave of probes")
	}
	started := make(chan struct{}, total)
	release := make(chan struct{})
	var inFlight, peak, completed atomic.Int32
	result := make(chan error, 1)
	go func() {
		result <- probeRetirementCustodyHosts(ctx, hosts, func(ctx context.Context, _ string) error {
			count := inFlight.Add(1)
			defer inFlight.Add(-1)
			for previous := peak.Load(); count > previous && !peak.CompareAndSwap(previous, count); previous = peak.Load() {
			}
			started <- struct{}{}
			select {
			case <-release:
				completed.Add(1)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	for range retirementCustodyProbeWorkers {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("first wave did not start")
		}
	}
	close(release)
	if err := <-result; err != nil || completed.Load() != total || peak.Load() != retirementCustodyProbeWorkers || inFlight.Load() != 0 {
		t.Fatalf("err=%v completed=%d peak=%d in-flight=%d", err, completed.Load(), peak.Load(), inFlight.Load())
	}
}

func TestRetirementCustodyHostProbeFailureCancelsAndJoins(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	siblingStarted := make(chan struct{})
	var siblingReturned atomic.Bool
	err := probeRetirementCustodyHosts(ctx, []string{"fail", "sibling"}, func(ctx context.Context, host string) error {
		if host == "fail" {
			select {
			case <-siblingStarted:
				return errors.New("unverified custody")
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		close(siblingStarted)
		<-ctx.Done()
		siblingReturned.Store(true)
		return ctx.Err()
	})
	if !errors.Is(err, ErrUnavailable) || !siblingReturned.Load() {
		t.Fatalf("err=%v sibling joined=%v", err, siblingReturned.Load())
	}
}
