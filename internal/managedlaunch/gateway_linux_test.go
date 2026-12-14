package managedlaunch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestExactStagedGatewayCommand(t *testing.T) {
	want := []string{"-config", "/run/controlplane/config/gateway.json", "--allow-experimental-active-tier1-writer", "--wait-for-managed-dir-activation"}
	if !ExactStagedGatewayArgs(want) || ExactStagedGatewayArgs(want[2:]) ||
		ExactStagedGatewayArgs(append(want, "--allow-experimental-management")) ||
		ExactStagedGatewayArgs([]string{"-config", "/another.json", want[2], want[3]}) {
		t.Fatal("staged gateway command contract changed")
	}
}

func TestStagedGatewayWaitsForOwnerOnlyAtomicPublication(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.json")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	type outcome struct {
		raw []byte
		err error
	}
	out := make(chan outcome, 1)
	go func() {
		raw, err := WaitForConfiguration(ctx, path)
		out <- outcome{raw, err}
	}()
	stage := filepath.Join(dir, ".unpublished")
	if err := os.WriteFile(stage, []byte("complete"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-out:
		t.Fatalf("returned before configuration publication: %v", result.err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := os.Rename(stage, path); err != nil {
		t.Fatal(err)
	}
	r := <-out
	if r.err != nil || string(r.raw) != "complete" {
		t.Fatalf("did not accept atomic publication: %v", r.err)
	}
}

func TestStagedGatewayRejectsInvalidFileInsteadOfWaiting(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.json")
	if err := os.Symlink(filepath.Join(dir, "absent"), path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := WaitForConfiguration(ctx, path); !errors.Is(err, securefiles.ErrFile) {
		t.Fatalf("invalid file confused with pending state: %v", err)
	}
}
