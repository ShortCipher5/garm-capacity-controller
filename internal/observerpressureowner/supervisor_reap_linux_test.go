//go:build linux

package observerpressureowner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReapFixture(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--reap-fixture" {
		return
	}
	dir := os.Args[len(os.Args)-1]
	ctx, cancel, err := WatchInherited(context.Background(), 3, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if err := os.WriteFile(filepath.Join(dir, "revoked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("parent did not allow exit")
}

func TestDirectObserverReap(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var s Supervisor
	if _, err := s.Start(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("started missing executable")
	}
	args := []string{"-test.run=^TestReapFixture$", "--", "--reap-fixture", dir}
	g, err := s.Start(path, args...)
	if err != nil {
		t.Fatal(err)
	}
	bounded := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 8*time.Second)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(dir, "release"), nil, 0600)
		ctx, cancel := bounded()
		defer cancel()
		_ = s.Revoke(ctx, g)
	})
	waitMarker := func(name string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("missing %s", name)
	}
	waitMarker("ready")
	expired, stop := context.WithTimeout(context.Background(), 0)
	defer stop()
	if err := s.Revoke(expired, g); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("revocation must not imply reap: %v", err)
	}
	waitMarker("revoked")
	if _, err := s.Start(path, args...); !errors.Is(err, errGeneration) {
		t.Fatalf("overlapping replacement: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := bounded()
	defer cancel()
	if err := s.Revoke(ctx, g); err != nil {
		t.Fatal(err)
	}
	next, err := s.Start(path, "-test.run=^$")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, g); !errors.Is(err, errGeneration) {
		t.Fatalf("stale token: %v", err)
	}
	if err := s.Revoke(ctx, next); err != nil {
		t.Fatal(err)
	}
}
