//go:build linux

package nativecapsule

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type provisioningAnchorFixture struct {
	root, state         *os.File
	rootPath, statePath string
	birth, plan         string
}

func newProvisioningAnchorFixture(t *testing.T) provisioningAnchorFixture {
	t.Helper()
	root := filepath.Join(t.TempDir(), "artifact")
	state := filepath.Join(root, "state")
	for _, name := range []string{root, state} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	open := func(path string) *os.File {
		t.Helper()
		fd, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fd.Close() })
		return fd
	}
	return provisioningAnchorFixture{open(root), open(state), root, state, strings.Repeat("a", 64), strings.Repeat("b", 64)}
}

func (f provisioningAnchorFixture) create(t *testing.T) provisioningBirthAnchor {
	t.Helper()
	a, err := createOwnedProvisioningBirthAnchor(context.Background(), f.root, f.state, f.birth, uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func (f provisioningAnchorFixture) writePair(t *testing.T, path, plan string) {
	t.Helper()
	bytes, err := json.Marshal(provisioningRecord{Version: 1, BirthID: f.birth, Digest: plan})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"provision-attempt.json", "provision-complete.json"} {
		if err := os.WriteFile(filepath.Join(path, entry), bytes, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProvisioningBirthAnchorFreshPlanAndAliasClose(t *testing.T) {
	ctx := context.Background()
	f := newProvisioningAnchorFixture(t)
	a := f.create(t)
	if a.verify(ctx) != ErrCapsule {
		t.Fatal("unapproved plan returned evidence")
	}
	if err := f.root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.state.Close(); err != nil {
		t.Fatal(err)
	}
	// The anchor owns independent descriptor references until its own Close.
	if err := a.pinApprovedPlan(ctx, f.plan); err != nil {
		t.Fatal(err)
	}
	for _, again := range []string{f.plan, strings.Repeat("c", 64)} {
		if a.pinApprovedPlan(ctx, again) != ErrCapsule {
			t.Fatal("plan approval was replayed or replaced")
		}
	}
	birthPath := filepath.Join(f.statePath, f.birth)
	f.writePair(t, birthPath, f.plan)
	if err := a.verify(ctx); err != nil {
		t.Fatal("original held approval did not compose with exact stamps", err)
	}
	alias := a
	alias.Close()
	if a.verify(ctx) != ErrCapsule || a.pinApprovedPlan(ctx, f.plan) != ErrCapsule {
		t.Fatal("copy survived a shared close")
	}
	if _, err := os.Stat(filepath.Join(birthPath, "provision-complete.json")); err != nil {
		t.Fatal("close removed original durable state", err)
	}
}

func TestProvisioningBirthAnchorRefusesAdoption(t *testing.T) {
	for _, mode := range []string{"existing birth", "swapped state", "state symlink", "closed state", "wrong held state", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newProvisioningAnchorFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			birthPath := filepath.Join(f.statePath, f.birth)
			originalState := filepath.Join(f.rootPath, "original-state")
			held := f.state
			switch mode {
			case "existing birth":
				must(os.Mkdir(birthPath, 0700))
				f.writePair(t, birthPath, f.plan)
			case "swapped state":
				must(os.Rename(f.statePath, originalState))
				must(os.Mkdir(f.statePath, 0700))
			case "state symlink":
				must(os.Rename(f.statePath, originalState))
				must(os.Symlink("original-state", f.statePath))
			case "closed state":
				must(f.state.Close())
			case "wrong held state":
				held = f.root
			case "canceled":
				cancel()
			}
			a, err := createOwnedProvisioningBirthAnchor(ctx, f.root, held, f.birth, uint32(os.Geteuid()), uint32(os.Getegid()))
			if err != ErrCapsule || a.state != nil {
				t.Fatalf("unavailable or non-fresh directory acquired: %v", err)
			}
			if mode == "existing birth" {
				if _, e := os.Stat(filepath.Join(birthPath, "provision-complete.json")); e != nil {
					t.Fatal("denial removed original records", e)
				}
			} else {
				for _, p := range []string{birthPath, filepath.Join(originalState, f.birth)} {
					if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
						t.Fatalf("refusal created a new directory: %v", e)
					}
				}
			}
		})
	}
}

func TestProvisioningBirthAnchorRefusesChangedOriginalAttachment(t *testing.T) {
	for _, mode := range []string{"replace birth", "replace state", "replace before pin", "wrong plan files", "late pin"} {
		t.Run(mode, func(t *testing.T) {
			f := newProvisioningAnchorFixture(t)
			ctx := context.Background()
			a := f.create(t)
			birthPath := filepath.Join(f.statePath, f.birth)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "replace before pin" {
				must(os.Rename(birthPath, filepath.Join(f.statePath, "prior-birth")))
				must(os.Mkdir(birthPath, 0700))
				if a.pinApprovedPlan(ctx, f.plan) != ErrCapsule {
					t.Fatal("plan pins only the original birth")
				}
				return
			}
			if mode == "late pin" {
				f.writePair(t, birthPath, f.plan)
				if a.pinApprovedPlan(ctx, f.plan) != ErrCapsule || a.verify(ctx) != ErrCapsule {
					t.Fatal("already-existing stamps cannot supply an accepted plan")
				}
				return
			}
			must(a.pinApprovedPlan(ctx, f.plan))
			f.writePair(t, birthPath, f.plan)
			must(a.verify(ctx))
			switch mode {
			case "replace birth":
				must(os.Rename(birthPath, filepath.Join(f.statePath, "prior-birth")))
				must(os.Mkdir(birthPath, 0700))
				f.writePair(t, birthPath, f.plan)
			case "replace state":
				prior := filepath.Join(f.rootPath, "prior-state")
				must(os.Rename(f.statePath, prior))
				must(os.Mkdir(f.statePath, 0700))
				must(os.Mkdir(birthPath, 0700))
				f.writePair(t, birthPath, f.plan)
			case "wrong plan files":
				f.writePair(t, birthPath, strings.Repeat("c", 64))
			}
			if a.verify(ctx) != ErrCapsule {
				t.Fatal("a changed authority was accepted")
			}
			if mode == "wrong plan files" {
				f.writePair(t, birthPath, f.plan)
				if a.verify(ctx) != ErrCapsule {
					t.Fatal("a previously failed scope must not be reactivated")
				}
			}
		})
	}
}
