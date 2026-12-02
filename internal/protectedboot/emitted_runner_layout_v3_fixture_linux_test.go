//go:build linux && garm_protected_layout_v3_fixture && garm_protected_layout_v3_composed_fixture

package protectedboot

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This reader consumes the exact bytes from the original synthetic stage,
// assembly, and preflight. It is not an Incus importer or a production reader.
func readEmittedV3Pin(parent int, name, want string, cap int64) ([]byte, error) {
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: fixtureV3PathRules,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before, after, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 ||
		before.Uid != uint32(os.Geteuid()) || before.Size < 1 || before.Size > cap {
		return nil, ErrPayload
	}
	b, err := io.ReadAll(io.LimitReader(f, cap+1))
	if err != nil || int64(len(b)) != before.Size || Hash(b) != want ||
		unix.Fstat(fd, &after) != nil || !fixtureV3Same(before, after) ||
		unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !fixtureV3Same(before, named) {
		return nil, ErrPayload
	}
	return b, nil
}

type emittedV3TarEntry struct {
	kind byte
	size int64
	mode int64
	sha  string
	link string
}

// Project archive metadata from independently pinned, preflight-verified
// lock bytes; do not define a second stage/layout policy or use the receipt as
// authority. Only this fixed synthetic fixture's directory defaults are used.
func emittedV3RootInventory(lock []byte) (map[string]emittedV3TarEntry, error) {
	var observed struct {
		Epoch int64 `json:"epoch"`
		Files map[string]struct {
			syntheticV3File
			Target string `json:"target"`
		} `json:"files"`
	}
	if json.Unmarshal(lock, &observed) != nil || observed.Epoch != 1700000000 || len(observed.Files) != 8 {
		return nil, ErrPayload
	}
	m := make(map[string]emittedV3TarEntry, 30)
	for name, observed := range observed.Files {
		if observed.Target != "" {
			m[name] = emittedV3TarEntry{kind: tar.TypeSymlink, mode: 0777, link: observed.Target}
		} else {
			mode, err := strconv.ParseInt(observed.Mode, 8, 64)
			if err != nil {
				return nil, ErrPayload
			}
			m[name] = emittedV3TarEntry{kind: tar.TypeReg, size: observed.Size, mode: mode, sha: observed.SHA256}
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			m[parent+"/"] = emittedV3TarEntry{kind: tar.TypeDir, mode: 0755}
		}
	}
	for _, dir := range []string{"dev/", "proc/", "sys/", "run/"} {
		m[dir] = emittedV3TarEntry{kind: tar.TypeDir, mode: 0755}
	}
	m["tmp/"] = emittedV3TarEntry{kind: tar.TypeDir, mode: 01777}
	if len(m) != 30 {
		return nil, ErrPayload
	}
	return m, nil
}

func emittedV3HeldLeaves(d syntheticV3Descriptor, layout lockedRunnerLayoutV3, expected map[string]emittedV3TarEntry) (map[string]bool, error) {
	extract := make(map[string]bool, len(d.Regular)+len(layout.Links)+1)
	add := func(name string, pin syntheticV3File) bool {
		mode, err := strconv.ParseInt(pin.Mode, 8, 64)
		member := expected[name]
		if err != nil || member != (emittedV3TarEntry{kind: tar.TypeReg, size: pin.Size, mode: mode, sha: pin.SHA256}) {
			return false
		}
		extract[name] = true
		return true
	}
	if !add(fixtureV3Init, d.Init) {
		return nil, ErrPayload
	}
	for name, pin := range d.Regular {
		if !add(fixtureV3Runner+"/"+name, pin) {
			return nil, ErrPayload
		}
	}
	for name, literal := range layout.Links {
		name = fixtureV3Runner + "/" + name
		if expected[name] != (emittedV3TarEntry{kind: tar.TypeSymlink, mode: 0777, link: literal}) {
			return nil, ErrPayload
		}
		extract[name] = true
	}
	return extract, nil
}

func checkEmittedV3USTAR(pinned []byte, expected map[string]emittedV3TarEntry, extract map[string]bool) (map[string][]byte, error) {
	r := tar.NewReader(bytes.NewReader(pinned))
	files := make(map[string][]byte, len(extract))
	seen := make(map[string]bool, len(expected))
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		want, ok := expected[h.Name]
		if !ok || seen[h.Name] || h.Format != tar.FormatUSTAR || h.Typeflag != want.kind ||
			h.Size != want.size || h.Mode != want.mode || h.Linkname != want.link ||
			h.Uid != 0 || h.Gid != 0 || h.Uname != "root" || h.Gname != "root" ||
			h.ModTime.Unix() != 1700000000 || h.Devmajor != 0 || h.Devminor != 0 ||
			len(h.PAXRecords) != 0 || len(h.Xattrs) != 0 {
			return nil, fmt.Errorf("unexpected or changed synthetic USTAR header: %s: %w", h.Name, ErrPayload)
		}
		seen[h.Name] = true
		if h.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(io.LimitReader(r, 129))
			if err != nil || int64(len(b)) != want.size || Hash(b) != want.sha {
				return nil, ErrPayload
			}
			if extract[h.Name] {
				files[h.Name] = b
			}
		} else if h.Typeflag == tar.TypeSymlink && extract[h.Name] {
			files[h.Name] = []byte(h.Linkname)
		}
	}
	if len(seen) != len(expected) || len(files) != len(extract) {
		return nil, ErrPayload
	}
	return files, nil
}

// Only write descriptor-defined fixture leaves, never an arbitrary tar name
// or a host import. The link is created after all ordinary files, and excluded
// base files/links are not materialized. Local UID/GID and the private root
// differ from an installed root-owned image; no chown, mount or execution.
func materializeEmittedV3HeldRoot(t *testing.T, d syntheticV3Descriptor, layout lockedRunnerLayoutV3, data map[string][]byte) *os.File {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	target := func(name string) string {
		at := filepath.Join(base, name)
		dir := filepath.Dir(at)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		for ; dir != base; dir = filepath.Dir(dir) {
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
		}
		return at
	}
	write := func(name string, pin syntheticV3File) {
		body := data[name]
		if int64(len(body)) != pin.Size || Hash(body) != pin.SHA256 {
			t.Fatalf("archive bytes differ from held fixture descriptor: %s", name)
		}
		mode := os.FileMode(0444)
		if pin.Mode == "0555" {
			mode = 0555
		}
		f, err := os.OpenFile(target(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(body)
		modeErr := f.Chmod(mode)
		if err := errors.Join(writeErr, modeErr, f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	write(fixtureV3Init, d.Init)
	for name, pin := range d.Regular {
		write(fixtureV3Runner+"/"+name, pin)
	}
	for name, literal := range layout.Links {
		name = fixtureV3Runner + "/" + name
		if string(data[name]) != literal {
			t.Fatal("archive link differs from held fixture descriptor")
		}
		if err := os.Symlink(string(data[name]), target(name)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestSyntheticV3EmittedPairHeldRoot(t *testing.T) {
	raw := syntheticV3FixtureRaw(t)
	d, layout, err := decodeSyntheticV3Fixture(raw)
	if err != nil {
		t.Fatal(err)
	}
	scratch := os.Getenv("GARM_SYNTHETIC_V3_PAIR")
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if scratch == "" || !filepath.IsAbs(scratch) || uid == 0 {
		t.Fatal("synthetic stage/assembly driver must supply private unprivileged scratch")
	}
	parent, err := unix.Open(scratch, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || st.Uid != uid || st.Gid != gid || st.Mode&07777 != 0700 {
		t.Fatal("synthetic producer scratch is not private to the current user")
	}
	pinned := func(name, pin string, cap int64) []byte {
		t.Helper()
		b, err := readEmittedV3Pin(parent, name, pin, cap)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return b
	}
	pinned("reviewed-stage.json", d.StageSHA, 16<<10)
	pinned("synthetic-runner.tar.gz", d.ArchiveSHA, 16<<10)
	lock := pinned("reviewed-assembly.json", d.AssemblySHA, 16<<10)
	rootfs := pinned("out/rootfs.tar", d.RootfsSHA, 64<<10)
	metadata := pinned("out/metadata.tar", d.MetadataSHA, 16<<10)
	expected, err := emittedV3RootInventory(lock)
	if err != nil {
		t.Fatal(err)
	}
	// Metadata body comes from the fixed Python fixture; compare its exact
	// established bytes, without accepting candidates' receipt expectations.
	metadataBody := []byte("{\"architecture\":\"x86_64\",\"creation_date\":1700000000,\"properties\":{\"description\":\"Unqualified protected runner fixture\"}}\n")
	metadataMembers := map[string]emittedV3TarEntry{"metadata.yaml": {
		kind: tar.TypeReg, mode: 0444, sha: Hash(metadataBody), size: int64(len(metadataBody)),
	}}
	if _, err := checkEmittedV3USTAR(metadata, metadataMembers, nil); err != nil {
		t.Fatalf("metadata members: %v", err)
	}
	extract, err := emittedV3HeldLeaves(d, layout, expected)
	if err != nil {
		t.Fatalf("reviewed archive and held descriptor disagree: %v", err)
	}
	data, err := checkEmittedV3USTAR(rootfs, expected, extract)
	if err != nil {
		t.Fatalf("rootfs members: %v", err)
	}
	root := materializeEmittedV3HeldRoot(t, d, layout, data)
	if err := verifySyntheticV3HeldRoot(raw, root, uid, gid); err != nil {
		t.Fatalf("actual emitted fixture bytes did not pass the held-root verifier: %v", err)
	}

	t.Run("held descriptor mode must equal archive mode", func(t *testing.T) {
		changed := d
		changed.Init.Mode = "0444"
		if out, err := emittedV3HeldLeaves(changed, layout, expected); !errors.Is(err, ErrPayload) || out != nil {
			t.Fatalf("held mode disagreement did not refuse all materialization data: %v", err)
		}
	})
	t.Run("wrong archive pin drops unchanged bytes", func(t *testing.T) {
		if _, err := readEmittedV3Pin(parent, "out/rootfs.tar", strings.Repeat("0", 64), 64<<10); !errors.Is(err, ErrPayload) {
			t.Fatalf("invalid archive pin was not refused: %v", err)
		}
	})
	t.Run("otherwise pinned archive obeys member projection", func(t *testing.T) {
		leaf := fixtureV3Runner + "/" + fixtureV3Link
		want := expected[leaf]
		want.link = "not-the-reviewed-link"
		expected[leaf] = want
		if out, err := checkEmittedV3USTAR(rootfs, expected, extract); !errors.Is(err, ErrPayload) || out != nil {
			t.Fatalf("header disagreement did not refuse all materialization data: %v", err)
		}
	})
}
