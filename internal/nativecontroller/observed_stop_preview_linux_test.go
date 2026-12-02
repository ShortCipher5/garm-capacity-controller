//go:build linux

package nativecontroller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestCommitObservedPreviewStopKeepsRuntimeFence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := admission.Config{
		Global:            admission.Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1},
		MaxObservationAge: time.Minute,
		Hosts:             map[string]admission.Host{"fixture": {Mode: "enabled", ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{"fixture": {Hosts: []string{"fixture"}}},
	}
	db, identity := filepath.Join(dir, "runtime.db"), filepath.Join(dir, "runtime.key")
	if err := admission.InitializeSQLite(db, identity, cfg); err != nil {
		t.Fatal(err)
	}
	runtime, err := admission.OpenRuntimeSQLite(db, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	c := &Coordinator{store: runtime, poll: time.Millisecond, timeout: time.Second}
	if _, err := c.commitObservedPreviewStop(context.Background(), "fixture", "claim"); !errors.Is(err, ErrUnqualified) {
		t.Fatal("runtime retirement fence bypassed", err)
	}
	offline, err := admission.OpenSQLite(filepath.Join(dir, "preview.db"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer offline.Close()
	c.store = offline
	if _, err := c.commitObservedPreviewStop(context.Background(), "fixture", "claim"); !errors.Is(err, ErrUnknown) {
		t.Fatal("preview accepted nonexistent original claim", err)
	}
}
