//go:build linux && garm_protected_layout_v3_fixture

package protectedboot

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	fixtureV3DescriptorSHA = "69116e316b85ad221dad76177f9a69b9af7ab9dae1b74981e668d8dcba5d026e"
	fixtureV3LayoutSHA     = "775b2dd36ace30ea3447d0ed735a486294456d0684eb9999f972fcb70996c59b"
	fixtureV3Runner        = "opt/actions-runner"
	fixtureV3Init          = "usr/lib/garm-capacity/protected-init"
	fixtureV3Scoped        = "externals/node20/lib/node_modules/npm/node_modules/@pkgjs/example/index.js"
	fixtureV3Target        = "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
	fixtureV3Link          = "externals/node20/bin/npm"
	fixtureV3Literal       = "../lib/node_modules/npm/bin/npm-cli.js"
	fixtureV3PathRules     = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
)

type syntheticV3File struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
}

type syntheticV3Descriptor struct {
	Schema        string                     `json:"schema"`
	Fixture       string                     `json:"fixture_id"`
	Stage         string                     `json:"stage_schema"`
	Assembly      string                     `json:"assembly_schema"`
	LayoutVersion string                     `json:"layout_version"`
	ArchiveSHA    string                     `json:"archive_sha256"`
	StageSHA      string                     `json:"stage_lock_sha256"`
	AssemblySHA   string                     `json:"assembly_lock_sha256"`
	RootfsSHA     string                     `json:"rootfs_sha256"`
	MetadataSHA   string                     `json:"metadata_sha256"`
	ProfileID     string                     `json:"profile_id"`
	Release       string                     `json:"runner_release"`
	RunnerUID     uint32                     `json:"runner_uid"`
	RunnerGID     uint32                     `json:"runner_gid"`
	BootQualified bool                       `json:"boot_qualified"`
	Init          syntheticV3File            `json:"init"`
	LauncherSHA   string                     `json:"launcher_sha256"`
	LayoutSHA     string                     `json:"layout_sha256"`
	Layout        json.RawMessage            `json:"layout"`
	Regular       map[string]syntheticV3File `json:"regular"`
}

func decodeSyntheticV3Fixture(raw []byte) (syntheticV3Descriptor, lockedRunnerLayoutV3, error) {
	var d syntheticV3Descriptor
	var empty lockedRunnerLayoutV3
	// This fixed approval is only a synthetic test pin, never an image or
	// enrollment authority. No expected value comes from the observed root.
	if len(raw) == 0 || len(raw) > 1<<20 || Hash(raw) != fixtureV3DescriptorSHA {
		return d, empty, ErrPayload
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(&d) != nil || strict.Decode(new(any)) != io.EOF {
		return syntheticV3Descriptor{}, empty, ErrPayload
	}
	canonical, err := json.Marshal(d)
	if err != nil || !bytes.Equal(canonical, raw) ||
		d.Schema != "protected-runner-image-fixture/v3" || d.Fixture != "r2-synthetic-held-root-read" ||
		d.Stage != "protected-runner-stage-v3" || d.Assembly != "protected-guest-assembly-v3" ||
		d.LayoutVersion != "protected-runner-layout/v3" || d.LayoutSHA != fixtureV3LayoutSHA ||
		d.ProfileID != "synthetic-scoped-npm-v3" || d.Release != "0.0.0" || d.RunnerUID != 1001 || d.RunnerGID != 1001 ||
		d.BootQualified || d.Init.Size != 64 || d.Init.Mode != "0555" || d.LauncherSHA != d.Init.SHA256 ||
		!lockedV3Pin(d.Init.SHA256) || !lockedV3Pin(d.ArchiveSHA) || !lockedV3Pin(d.StageSHA) ||
		!lockedV3Pin(d.AssemblySHA) || !lockedV3Pin(d.RootfsSHA) || !lockedV3Pin(d.MetadataSHA) {
		return syntheticV3Descriptor{}, empty, ErrPayload
	}
	layout, err := decodeLockedRunnerLayoutV3(d.Layout, fixtureV3LayoutSHA)
	if err != nil || len(layout.Files) != len(d.Regular) || len(d.Regular) != 4 ||
		len(layout.Links) != 1 || layout.Links[fixtureV3Link] != fixtureV3Literal {
		return syntheticV3Descriptor{}, empty, ErrPayload
	}
	for name, sha := range layout.Files {
		pin := d.Regular[name]
		if pin.SHA256 != sha || pin.Size <= 0 || pin.Size > 128 || (pin.Mode != "0444" && pin.Mode != "0555") {
			return syntheticV3Descriptor{}, empty, ErrPayload
		}
	}
	if d.Regular[fixtureV3Target].Mode != "0555" || d.Regular["bin/Runner.Listener"].Mode != "0555" {
		return syntheticV3Descriptor{}, empty, ErrPayload
	}
	return d, layout, nil
}

type fixtureV3Reader struct {
	uid, gid uint32
	device   uint64
	mount    uint64
}

func fixtureV3Stat(fd int) (unix.Stat_t, uint64, error) {
	var st unix.Stat_t
	var sx unix.Statx_t
	if err := unix.Fstat(fd, &st); err != nil {
		return st, 0, err
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &sx); err != nil {
		return st, 0, err
	}
	if sx.Mask&unix.STATX_MNT_ID == 0 || sx.Mnt_id == 0 {
		return st, 0, ErrPayload
	}
	return st, sx.Mnt_id, nil
}

func fixtureV3Same(a, b unix.Stat_t) bool {
	// Atime may legitimately change due to the read itself.
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size &&
		a.Uid == b.Uid && a.Gid == b.Gid && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}

func (r fixtureV3Reader) stat(fd int, kind, mode uint32) (unix.Stat_t, error) {
	st, mnt, err := fixtureV3Stat(fd)
	if err != nil {
		return st, err
	}
	if uint64(st.Dev) != r.device || mnt != r.mount || st.Uid != r.uid || st.Gid != r.gid ||
		st.Mode&unix.S_IFMT != kind || st.Mode&07777 != mode ||
		(kind != unix.S_IFDIR && st.Nlink != 1) {
		return st, ErrPayload
	}
	return st, nil
}

// The parent remains held; after hashing or walking, the exact same entry
// must still be named, not just the old inode pinned by our child descriptor.
func (r fixtureV3Reader) withEntry(parent int, name string, flags int, kind, mode uint32, read func(int, unix.Stat_t) error) error {
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Resolve: fixtureV3PathRules,
	})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	before, err := r.stat(fd, kind, mode)
	if err != nil {
		return err
	}
	if err = read(fd, before); err != nil {
		return err
	}
	after, err := r.stat(fd, kind, mode)
	var named unix.Stat_t
	if err != nil || !fixtureV3Same(before, after) ||
		unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !fixtureV3Same(before, named) {
		return ErrPayload
	}
	return nil
}

func (r fixtureV3Reader) directories(parent int, parts []string, read func(int) error) error {
	if len(parts) == 0 {
		return read(parent)
	}
	return r.withEntry(parent, parts[0], unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR, 0755,
		func(fd int, _ unix.Stat_t) error { return r.directories(fd, parts[1:], read) })
}

func (r fixtureV3Reader) regular(parent int, name string, pin syntheticV3File, elfStub bool) error {
	mode := uint32(0444)
	if pin.Mode == "0555" {
		mode = 0555
	}
	return r.withEntry(parent, name, unix.O_RDONLY|unix.O_NONBLOCK, unix.S_IFREG, mode,
		func(fd int, st unix.Stat_t) error {
			n, err := unix.Flistxattr(fd, nil)
			if err != nil || n != 0 || st.Size != pin.Size {
				return ErrPayload
			}
			buf := make([]byte, pin.Size+1)
			count := 0
			for count < len(buf) {
				got, err := unix.Read(fd, buf[count:])
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if err != nil {
					return err
				}
				if got == 0 {
					break
				}
				count += got
			}
			if int64(count) != pin.Size || Hash(buf[:count]) != pin.SHA256 {
				return ErrPayload
			}
			if elfStub && (count != 64 || !bytes.Equal(buf[:7], []byte("\x7fELF\x02\x01\x01")) ||
				buf[16] != 2 || buf[17] != 0 || buf[18] != 62 || buf[19] != 0) {
				return ErrPayload
			}
			return nil
		})
}

func (r fixtureV3Reader) link(parent int, name, literal string) error {
	// Last-component O_PATH|O_NOFOLLOW retains the symlink inode, not its
	// referent. Never resolve link text via filesystem. Its pinned regular
	// target is read separately in the ordinary inventory.
	return r.withEntry(parent, name, unix.O_PATH, unix.S_IFLNK, 0777,
		func(fd int, st unix.Stat_t) error {
			buf := make([]byte, len(literal)+1)
			n, err := unix.Readlinkat(fd, "", buf)
			if err != nil || st.Size != int64(len(literal)) || n != len(literal) || string(buf[:n]) != literal {
				return ErrPayload
			}
			return nil
		})
}

// Build an exact directory inventory from fixed authenticated fixture leaves.
func fixtureV3Children(layout lockedRunnerLayoutV3) map[string]map[string]bool {
	children := map[string]map[string]bool{}
	add := func(name string) {
		for at := name; at != "."; at = path.Dir(at) {
			key := path.Dir(at)
			if children[key] == nil {
				children[key] = map[string]bool{}
			}
			children[key][path.Base(at)] = true
		}
	}
	for name := range layout.Files {
		add(name)
	}
	for name := range layout.Links {
		add(name)
	}
	return children
}

func (r fixtureV3Reader) runnerTree(fd int, dir string, dirs map[string]map[string]bool, d syntheticV3Descriptor, layout lockedRunnerLayoutV3) error {
	children := dirs[dir]
	// Keep the original directory held; the duplicate exists solely for
	// bounded readdir and is closed before comparing original entry identity.
	copyFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(copyFD), "fixture-directory")
	defer f.Close()
	actual, err := f.Readdirnames(len(children) + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(actual) != len(children) {
		return ErrPayload
	}
	more, err := f.Readdirnames(1)
	if len(more) != 0 || !errors.Is(err, io.EOF) {
		return ErrPayload
	}
	seen := map[string]bool{}
	for _, name := range actual {
		if !children[name] || seen[name] {
			return ErrPayload
		}
		seen[name] = true
		rel := path.Join(dir, name)
		var err error
		if dirs[rel] != nil {
			err = r.directories(fd, []string{name}, func(next int) error { return r.runnerTree(next, rel, dirs, d, layout) })
		} else if literal, ok := layout.Links[rel]; ok {
			err = r.link(fd, name, literal)
		} else if pin, ok := d.Regular[rel]; ok {
			err = r.regular(fd, name, pin, rel == "bin/Runner.Listener")
		} else {
			return ErrPayload
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The only entry point is a tagged test. The independently chosen local
// fixture owner is not the runner UID above and cannot simulate root/PID1.
func verifySyntheticV3HeldRoot(raw []byte, root *os.File, localUID, localGID uint32) error {
	d, layout, err := decodeSyntheticV3Fixture(raw)
	if err != nil || root == nil {
		return ErrPayload
	}
	conn, err := root.SyscallConn()
	if err != nil {
		return err
	}
	var checked error
	if err = conn.Control(func(fd uintptr) {
		st, mount, err := fixtureV3Stat(int(fd))
		if err != nil {
			checked = err
			return
		}
		r := fixtureV3Reader{uid: localUID, gid: localGID, device: uint64(st.Dev), mount: mount}
		before, err := r.stat(int(fd), unix.S_IFDIR, 0700)
		if err != nil {
			checked = err
			return
		}
		checked = r.directories(int(fd), strings.Split(path.Dir(fixtureV3Init), "/"), func(parent int) error {
			return r.regular(parent, path.Base(fixtureV3Init), d.Init, true)
		})
		if checked != nil {
			return
		}
		checked = r.directories(int(fd), strings.Split(fixtureV3Runner, "/"), func(runner int) error {
			return r.runnerTree(runner, ".", fixtureV3Children(layout), d, layout)
		})
		if checked != nil {
			return
		}
		after, err := r.stat(int(fd), unix.S_IFDIR, 0700)
		if err != nil || !fixtureV3Same(before, after) {
			checked = ErrPayload
		}
	}); err != nil {
		return err
	}
	return checked
}

func syntheticV3FixtureRaw(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/runner_layout_v3_held_fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, found := bytes.CutSuffix(b, []byte("\n"))
	if !found {
		t.Fatal("missing fixture record delimiter")
	}
	return raw
}

func makeSyntheticV3FixtureRoot(t *testing.T) (string, *os.File) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	dirs := func(dir string) {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		for at := dir; at != base; at = filepath.Dir(at) {
			if err := os.Chmod(at, 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	init := make([]byte, 64)
	copy(init, "\x7fELF\x02\x01\x01")
	init[16], init[18] = 2, 62
	listener := bytes.Clone(init)
	listener[63] = 1
	for name, pin := range map[string]struct {
		body []byte
		mode os.FileMode
	}{
		fixtureV3Init:                                {init, 0555},
		fixtureV3Runner + "/bin/Runner.Listener":     {listener, 0555},
		fixtureV3Runner + "/bin/Runner.Listener.dll": {[]byte("synthetic managed listener\n"), 0444},
		fixtureV3Runner + "/" + fixtureV3Target:      {[]byte("synthetic npm target\n"), 0555},
		fixtureV3Runner + "/" + fixtureV3Scoped:      {[]byte("synthetic npm scope fixture\n"), 0444},
	} {
		p := filepath.Join(base, name)
		dirs(filepath.Dir(p))
		if err := os.WriteFile(p, pin.body, pin.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, pin.mode); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, fixtureV3Runner, fixtureV3Link)
	dirs(filepath.Dir(link))
	if err := os.Symlink(fixtureV3Literal, link); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return base, root
}

func TestSyntheticV3HeldRootReadsPinnedFixtureOnly(t *testing.T) {
	_, root := makeSyntheticV3FixtureRoot(t)
	raw := syntheticV3FixtureRaw(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if err := verifySyntheticV3HeldRoot(raw, root, uid, gid); err != nil {
		t.Fatalf("actual held synthetic fixture read refused: %v", err)
	}
	if _, err := Decode(raw); !errors.Is(err, ErrPayload) {
		t.Fatal("active v1 decoder accepted the tagged synthetic descriptor")
	}
	if err := verifySyntheticV3HeldRoot(raw, root, uid^1, gid); err == nil {
		t.Fatal("fixture owner did not match held root")
	}
	if err := verifySyntheticV3HeldRoot(raw, root, uid, gid^1); err == nil {
		t.Fatal("fixture group did not match held root")
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte(fixtureV3LayoutSHA), []byte(strings.Repeat("0", 64)), 1)} {
		if err := verifySyntheticV3HeldRoot(bad, root, uid, gid); !errors.Is(err, ErrPayload) {
			t.Fatal("wrong descriptor admitted with a valid held root")
		}
	}
	if err := verifySyntheticV3HeldRoot(raw, nil, uid, gid); !errors.Is(err, ErrPayload) {
		t.Fatal("missing held root admitted")
	}
}

func TestSyntheticV3HeldRootRefusesChangedActualFiles(t *testing.T) {
	for _, kind := range []string{
		"same-size bytes", "init bytes", "short file", "writable regular", "non-executable target", "hardlink",
		"rewritten literal", "link replaced by regular", "symlink ancestor", "writable ancestor", "extra entry", "missing entry",
	} {
		t.Run(kind, func(t *testing.T) {
			base, root := makeSyntheticV3FixtureRoot(t)
			runner := filepath.Join(base, fixtureV3Runner)
			scoped := filepath.Join(runner, fixtureV3Scoped)
			link := filepath.Join(runner, fixtureV3Link)
			rep := func(p string, body []byte, mode os.FileMode) error {
				if err := os.Remove(p); err != nil {
					return err
				}
				return os.WriteFile(p, body, mode)
			}
			original, err := os.ReadFile(scoped)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "same-size bytes":
				original[0] ^= 1
				err = rep(scoped, original, 0444)
			case "init bytes":
				p := filepath.Join(base, fixtureV3Init)
				body, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				body[63] ^= 1
				err = rep(p, body, 0555)
			case "short file":
				err = rep(scoped, original[1:], 0444)
			case "writable regular":
				err = os.Chmod(scoped, 0644)
			case "non-executable target":
				err = os.Chmod(filepath.Join(runner, fixtureV3Target), 0444)
			case "hardlink":
				err = os.Link(scoped, filepath.Join(base, "other-link"))
			case "rewritten literal":
				if e := os.Remove(link); e != nil {
					t.Fatal(e)
				}
				err = os.Symlink("../lib/./node_modules/npm/bin/npm-cli.js", link)
			case "link replaced by regular":
				err = rep(link, []byte(fixtureV3Literal), 0444)
			case "symlink ancestor":
				parent := filepath.Dir(scoped)
				backup := filepath.Join(base, "other-ancestor")
				if e := os.Rename(parent, backup); e != nil {
					t.Fatal(e)
				}
				err = os.Symlink(backup, parent)
			case "writable ancestor":
				err = os.Chmod(filepath.Dir(scoped), 0775)
			case "extra entry":
				err = os.WriteFile(filepath.Join(runner, "bin/extra-unused"), []byte("unused"), 0444)
			case "missing entry":
				err = os.Remove(scoped)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := verifySyntheticV3HeldRoot(syntheticV3FixtureRaw(t), root, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil {
				t.Fatalf("changed fixture accepted: %s", kind)
			}
		})
	}
}
