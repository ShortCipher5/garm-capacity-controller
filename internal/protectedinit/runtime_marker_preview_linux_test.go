//go:build linux

package protectedinit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func previewTempRuntime(t *testing.T) (*os.File, runtimeMarkerOwner, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	st, m, err := runtimeMarkerFDIdentity(int(f.Fd()))
	if err != nil {
		t.Fatal("test needs Linux STATX_MNT_ID readback", err)
	}
	return f, runtimeMarkerOwner{st.Uid, st.Gid, uint64(st.Dev), uint64(st.Ino), m}, dir
}

func TestRuntimeMarkerPreviewCreatesOnlyOneFreshChild(t *testing.T) {
	f, want, dir := previewTempRuntime(t)
	if err := createRuntimeMarkerPreview(f, want); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, runtimeMarkerDir)
	marker := filepath.Join(child, runtimeMarkerName)
	before, err := os.Lstat(marker)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0444 || before.Size() != 0 {
		t.Fatal("unexpected marker shape", before, err)
	}
	desc, err := os.ReadDir(child)
	if err != nil || len(desc) != 1 || desc[0].Name() != runtimeMarkerName {
		t.Fatal("runtime state precreated beyond marker", desc, err)
	}
	if err := createRuntimeMarkerPreview(f, want); !errors.Is(err, ErrRefused) {
		t.Fatal("existing marker was adopted", err)
	}
	after, err := os.Lstat(marker)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("refused retry changed original marker", err)
	}
}

func TestRuntimeMarkerPreviewRejectsWrongParentWithoutWriting(t *testing.T) {
	for _, kind := range []string{"owner", "mode", "inode", "mount"} {
		t.Run(kind, func(t *testing.T) {
			f, want, dir := previewTempRuntime(t)
			switch kind {
			case "owner":
				want.UID++
			case "mode":
				if err := f.Chmod(0770); err != nil {
					t.Fatal(err)
				}
			case "inode":
				want.Inode++
			case "mount":
				want.MountID++
			}
			if err := createRuntimeMarkerPreview(f, want); !errors.Is(err, ErrRefused) {
				t.Fatal("bad parent accepted", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, runtimeMarkerDir)); !os.IsNotExist(err) {
				t.Fatal("wrote runtime child before guard", err)
			}
		})
	}
}

func TestRuntimeMarkerPreviewDoesNotFollowExistingChild(t *testing.T) {
	f, want, dir := previewTempRuntime(t)
	target := t.TempDir()
	child := filepath.Join(dir, runtimeMarkerDir)
	if err := os.Symlink(target, child); err != nil {
		t.Fatal(err)
	}
	if err := createRuntimeMarkerPreview(f, want); !errors.Is(err, ErrRefused) {
		t.Fatal("symlink child adopted", err)
	}
	if got, err := os.Readlink(child); err != nil || got != target {
		t.Fatal("refusal replaced existing entry", got, err)
	}
	if items, err := os.ReadDir(target); err != nil || len(items) != 0 {
		t.Fatal("symlink target mutated", items, err)
	}
}
