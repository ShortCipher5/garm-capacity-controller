//go:build linux

package protectedinit

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func TestV4HeldBundleRejectsWrongLinksAndMutableLeaves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned asset check requires root; no mount is used")
	}
	listener := "bin/Runner.Listener"
	target := "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
	link := "externals/node20/bin/npm"
	literal := "../lib/node_modules/npm/bin/npm-cli.js"
	for _, tc := range []string{"valid", "literal", "unlisted", "target-rewritten", "target-writable", "target-noexec", "link-is-file", "symlink-ancestor", "hardlink", "missing"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			put := func(name, content string, mode os.FileMode) {
				f := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(f), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			prefix := filepath.Join(root, filepath.Dir(link))
			if err := os.MkdirAll(prefix, 0755); err != nil {
				t.Fatal(err)
			}
			put(listener, "listener", 0555)
			put(listener+".dll", "dll", 0444)
			mode := os.FileMode(0555)
			if tc == "target-noexec" {
				mode = 0444
			}
			if tc == "target-writable" {
				mode = 0755
			}
			content := "target"
			if tc == "target-rewritten" {
				content = "wrong"
			}
			if tc == "symlink-ancestor" {
				put("other/bin/npm-cli.js", content, mode)
				ancestor := filepath.Join(root, "externals/node20/lib/node_modules")
				if err := os.MkdirAll(ancestor, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(root, "other"), filepath.Join(ancestor, "npm")); err != nil {
					t.Fatal(err)
				}
			} else {
				put(target, content, mode)
			}
			if tc == "hardlink" {
				if err := os.Link(filepath.Join(root, target), filepath.Join(root, "other-alias")); err != nil {
					t.Fatal(err)
				}
			}
			switch tc {
			case "missing":
			case "link-is-file":
				put(link, "not a symlink", 0444)
			default:
				linkText := literal
				if tc == "literal" {
					linkText = "../lib/./node_modules/npm/bin/npm-cli.js"
				}
				if err := os.Symlink(linkText, filepath.Join(root, link)); err != nil {
					t.Fatal(err)
				}
			}
			inv := &protectedboot.RunnerLayoutV4{
				Files: map[string]string{listener: protectedboot.Hash([]byte("listener")), listener + ".dll": protectedboot.Hash([]byte("dll")), target: protectedboot.Hash([]byte("target"))},
				Links: map[string]string{},
			}
			if tc != "unlisted" {
				inv.Links[link] = literal
			}
			d, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			var dirs [2]*os.File
			for i, name := range []string{"bin", "externals"} {
				dirs[i], err = openV4Directory(int(d.Fd()), name, true)
				if err != nil {
					t.Fatal(err)
				}
				defer dirs[i].Close()
			}
			err = verifyV4Bundle(dirs, inv)
			if (err == nil) != (tc == "valid") {
				t.Fatalf("%s: %v", tc, err)
			}
		})
	}
}

// An opt-in smoke for the real Linux fd-bind and nested mount refusal logic.
// Run only in an explicitly isolated user+mount namespace.
func TestV4ReadonlyHeldBindAndNestedMountRefusal(t *testing.T) {
	if os.Getenv("GARM_PROTECTED_V4_PRIVATE_MOUNT_TEST") != "1" {
		t.Skip("isolated mount namespace required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("expected user namespace root")
	}
	root := t.TempDir()
	so := filepath.Join(root, "source")
	de := filepath.Join(root, "bound")
	if err := os.MkdirAll(filepath.Join(so, "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(de, 0755); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(so)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := unix.Mount("/proc/self/fd/"+strconv.FormatUint(uint64(source.Fd()), 10), de, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(de, unix.MNT_DETACH)
	if err := unix.Mount("", de, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		t.Fatal(err)
	}
	bound, err := os.Open(de)
	if err != nil {
		t.Fatal(err)
	}
	defer bound.Close()
	src, se := source.Stat()
	dst, ds := bound.Stat()
	if se != nil || ds != nil || !os.SameFile(src, dst) {
		t.Fatal("bind did not preserve held inode")
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(bound.Fd()), &st); err != nil || st.Flags&(unix.ST_RDONLY|unix.ST_NOSUID|unix.ST_NODEV) != (unix.ST_RDONLY|unix.ST_NOSUID|unix.ST_NODEV) {
		t.Fatal("bind did not hold expected restrictions", err)
	}
	if err := unix.Mount("tmpfs", filepath.Join(de, "nested"), "tmpfs", 0, "size=64k"); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(filepath.Join(de, "nested"), unix.MNT_DETACH)
	if child, err := openV4Directory(int(bound.Fd()), "nested", true); err == nil {
		child.Close()
		t.Fatal("submount crossed")
	}
}
