package hostpressurehistory

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestReadActiveProjection(t *testing.T) {
	history, err := New(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{Host: "host-a", Enrollment: "enrollment-a"}
	at := time.Unix(123, 0).UTC()
	if err := history.Record(scope, Observation{BootID: "boot", ObservedAt: at}); err != nil {
		t.Fatal(err)
	}
	recorder := &Recorder{history: history, scope: scope}
	valid := ActiveBinding{Scope: scope, Generation: 1, Recorder: recorder}
	for _, tc := range []struct {
		name   string
		change func(*ActiveBinding)
	}{
		{name: "stable"},
		{name: "changed-generation", change: func(b *ActiveBinding) { b.Generation++ }},
		{name: "changed-cohort", change: func(b *ActiveBinding) { b.Scope.Enrollment = "enrollment-b" }},
		{name: "changed-host", change: func(b *ActiveBinding) { b.Scope.Host = "host-b" }},
		{name: "changed-recorder", change: func(b *ActiveBinding) {
			b.Recorder = &Recorder{history: history, scope: scope}
		}},
		{name: "inactive", change: func(b *ActiveBinding) { b.Generation = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			points, err := ReadActiveProjection(context.Background(), func(_ context.Context, host string) (ActiveBinding, error) {
				if host != scope.Host {
					t.Fatalf("unexpected host %q", host)
				}
				reads++
				b := valid
				if reads == 2 && tc.change != nil {
					tc.change(&b)
				}
				return b, nil
			}, scope.Host, at, 1, time.Second)
			if reads != 2 {
				t.Fatalf("expected two authority reads, got %d", reads)
			}
			if tc.change != nil {
				if !errors.Is(err, ErrInactive) || points != nil {
					t.Fatalf("changed binding disclosed history: %+v, %v", points, err)
				}
			} else if err != nil || len(points) != 1 || !points[0].ObservedAt.Equal(at) {
				t.Fatalf("stable binding did not project history: %+v, %v", points, err)
			}
		})
	}
}
