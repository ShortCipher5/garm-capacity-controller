//go:build linux

package nativecapsule

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAnchoredOriginalProvisioningPreview(t *testing.T) {
	for _, mode := range []string{
		"exact", "wrong expected", "wrong stamp version", "other birth", "incomplete", "missing intent",
		"conflicting", "oversized", "noncanonical", "permissive file", "permissive directory",
		"symlinked entry", "hardlinked entries", "swapped directory", "symlinked directory", "lost descriptor", "canceled",
	} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			birth, plan := strings.Repeat("a", 64), strings.Repeat("b", 64)
			dir := filepath.Join(root, birth)
			for _, path := range []string{root, dir} {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			opener := func(path string) *os.File {
				t.Helper()
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				return f
			}
			parent, original := opener(root), opener(dir)
			stamp := func(v int, id, digest string) []byte {
				raw, err := json.Marshal(provisioningRecord{Version: v, BirthID: id, Digest: digest})
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			canonical := stamp(1, birth, plan)
			write := func(path string, value []byte) {
				t.Helper()
				if err := os.WriteFile(path, value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			attempt := filepath.Join(dir, "provision-attempt.json")
			complete := filepath.Join(dir, "provision-complete.json")
			write(attempt, canonical)
			write(complete, canonical)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "wrong expected":
				plan = strings.Repeat("c", 64)
			case "wrong stamp version":
				write(attempt, stamp(2, birth, plan))
				write(complete, stamp(2, birth, plan))
			case "other birth":
				old := stamp(1, strings.Repeat("c", 64), plan)
				write(attempt, old)
				write(complete, old)
			case "incomplete":
				must(os.Remove(complete))
			case "missing intent":
				must(os.Remove(attempt))
			case "conflicting":
				write(complete, stamp(1, birth, strings.Repeat("c", 64)))
			case "oversized":
				write(attempt, []byte(strings.Repeat("x", provisioningStampMaxBytes+1)))
			case "noncanonical":
				raw := append(append([]byte{}, canonical...), '\n')
				write(attempt, raw)
				write(complete, raw)
			case "permissive file":
				must(os.Chmod(complete, 0640))
			case "permissive directory":
				must(os.Chmod(dir, 0750))
			case "symlinked entry":
				must(os.Rename(complete, filepath.Join(dir, "other.json")))
				must(os.Symlink("other.json", complete))
			case "hardlinked entries":
				must(os.Remove(complete))
				must(os.Link(attempt, complete))
			case "swapped directory":
				must(os.Rename(dir, filepath.Join(root, "previous")))
				must(os.Mkdir(dir, 0700))
				write(attempt, canonical)
				write(complete, canonical)
			case "symlinked directory":
				must(os.Rename(dir, filepath.Join(root, "previous")))
				must(os.Symlink("previous", dir))
			case "lost descriptor":
				must(original.Close())
			case "canceled":
				cancel()
			}
			err := readAnchoredProvisioning(ctx, parent, original, birth, plan, uint32(os.Geteuid()), uint32(os.Getegid()))
			if mode == "exact" {
				if err != nil {
					t.Fatal("known anchored records should pass", err)
				}
				if os.Geteuid() != 0 && verifyOriginalProvisioningPreview(ctx, parent, original, birth, plan) != ErrCapsule {
					t.Fatal("root-owned boundary treated current test owner as root")
				}
			} else if err != ErrCapsule {
				t.Fatalf("unavailable or mismatched proof accepted: %v", err)
			}
		})
	}
}

func TestOriginalProvisioningRetainedFileRejectsLaterReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "birth")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	birth, digest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	stamp, err := json.Marshal(provisioningRecord{Version: 1, BirthID: birth, Digest: digest})
	if err != nil {
		t.Fatal(err)
	}
	const name = "provision-attempt.json"
	absolute := filepath.Join(path, name)
	if err := os.WriteFile(absolute, stamp, 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	parent, err := dupProvisioningDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parent)
	base, ok := readProvisioningIdentity(parent, uid, gid, unix.S_IFDIR, 0700)
	if !ok {
		t.Fatal("could not read mounted fixture directory")
	}
	observation, err := openProvisioningStamp(context.Background(), parent, name, stamp, base.mount, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer observation.file.Close()
	if !observation.current(parent, uid, gid) {
		t.Fatal("original attachment unavailable")
	}
	if err := os.Rename(absolute, filepath.Join(path, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(absolute, stamp, 0600); err != nil {
		t.Fatal(err)
	}
	if observation.current(parent, uid, gid) {
		t.Fatal("equal bytes did not retain original file attachment")
	}
}
