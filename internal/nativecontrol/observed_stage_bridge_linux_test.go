//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestStageStoppedObservedPreviewOrdersControllerCommitBeforeTake(t *testing.T) {
	f := fixtureObservedLifecycle()
	err := stageStoppedObservedPreview(context.Background(), f.lifecycle, f.intent, func(_ context.Context, permit, claim string) error {
		if permit != f.intent.PermitID || claim != fixtureLifecycleClaim {
			t.Fatal("lost original STOP key")
		}
		f.trace = append(f.trace, "controller-write")
		return nil
	})
	if err != nil || !reflect.DeepEqual(f.trace, []string{"match", "seal", "stop", "controller-write", "observe", "observe", "commit", "take", "revoke", "consume"}) {
		t.Fatal("incorrect STOP staging order", f.trace, err)
	}
}

func TestStageStoppedObservedPreviewDoesNotRetryAfterUnknownCommit(t *testing.T) {
	f := fixtureObservedLifecycle()
	commits := 0
	commit := func(context.Context, string, string) error {
		commits++
		return errors.New("lost acknowledgment")
	}
	for range 2 {
		if err := stageStoppedObservedPreview(context.Background(), f.lifecycle, f.intent, commit); err == nil {
			t.Fatal("unknown controller commit accepted")
		}
	}
	if commits != 1 || f.sent != 1 || f.consumed != 0 || f.delivered != 0 {
		t.Fatalf("commit retry or payload after uncertainty: %d/%d/%d/%d", commits, f.sent, f.consumed, f.delivered)
	}
}
