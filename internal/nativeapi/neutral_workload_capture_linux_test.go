//go:build linux

package nativeapi

import (
	"context"
	"errors"
	"testing"
)

func TestNeutralCaptureRejectsUnobservedWorkload(t *testing.T) {
	var w WorkloadCounterIdentity
	c, err := w.BeginNeutralWorkloadCapture(context.Background())
	defer c.Close()
	if err == nil || c.local != nil {
		t.Fatal("unobserved workload became a sampler")
	}
	if points, err := c.Seal(w); !errors.Is(err, ErrNative) || len(points.Points) != 0 {
		t.Fatal("empty cap could seal")
	}
}
