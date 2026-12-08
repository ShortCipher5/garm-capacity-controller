package brokerinput

import (
	"context"
	"errors"
	"testing"
	"time"
)

type advisoryPressureSourceFunc func(context.Context) (advisoryPressureRevision, error)

func (f advisoryPressureSourceFunc) CurrentAdvisoryPressureRevision(ctx context.Context) (advisoryPressureRevision, error) {
	return f(ctx)
}

func TestAdvisoryPressureChangesDuringCapture(t *testing.T) {
	ctx := context.Background()
	revision := advisoryPressureRevision{1}
	source := advisoryPressureSourceFunc(func(context.Context) (advisoryPressureRevision, error) { return revision, nil })
	read := func(context.Context) (ReadPlan, error) {
		revision = advisoryPressureRevision{2}
		return ReadPlan{}, nil
	}
	if _, _, err := captureAdvisoryPlan(ctx, read, source); err == nil {
		t.Fatal("accepted a plan generated across a pressure revision change")
	}
	if _, token, err := captureAdvisoryPlan(ctx, read, source); err != nil || token != revision {
		t.Fatalf("stable capture revision %v, error %v", token, err)
	}
	if _, token, err := captureAdvisoryPlan(ctx, read, nil); err != nil || token != (advisoryPressureRevision{}) {
		t.Fatalf("disabled revision %v, error %v", token, err)
	}
}

func TestAdvisoryPressureCacheFailsClosed(t *testing.T) {
	revision := advisoryPressureRevision{1}
	var sourceErr error
	plan := &ReadPlan{ExpiresAt: time.Now().Add(time.Minute)}
	s := &AdvisoryLoop{
		plan: plan, pressureRevision: revision,
		pressureSource: advisoryPressureSourceFunc(func(context.Context) (advisoryPressureRevision, error) { return revision, sourceErr }),
	}
	ctx := context.Background()
	if _, err := s.ReadPlan(ctx); err != nil {
		t.Fatal(err)
	}
	revision = advisoryPressureRevision{2}
	if _, err := s.ReadPlan(ctx); err == nil {
		t.Fatal("served pre-hold cache")
	}
	revision = advisoryPressureRevision{3}
	if _, err := s.ReadPlan(ctx); err == nil {
		t.Fatal("served pre-hold cache after recovery")
	}
	revision = advisoryPressureRevision{1}
	sourceErr = errors.New("unavailable")
	if _, err := s.ReadPlan(ctx); err == nil {
		t.Fatal("served a cached plan when the revision store was unavailable")
	}
}

func TestAdvisoryPressureReadDoesNotHoldCacheMutex(t *testing.T) {
	revision := advisoryPressureRevision{1}
	s := &AdvisoryLoop{plan: &ReadPlan{ExpiresAt: time.Now().Add(time.Minute)}, pressureRevision: revision}
	s.pressureSource = advisoryPressureSourceFunc(func(context.Context) (advisoryPressureRevision, error) {
		if !s.mu.TryLock() {
			t.Fatal("cache mutex held over revision validation")
		}
		defer s.mu.Unlock()
		s.plan = &ReadPlan{ExpiresAt: time.Now().Add(time.Minute)}
		return revision, nil
	})
	if _, err := s.ReadPlan(context.Background()); err == nil {
		t.Fatal("served a plan replaced during validation")
	}
}
