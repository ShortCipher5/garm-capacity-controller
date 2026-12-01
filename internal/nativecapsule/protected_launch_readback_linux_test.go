//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
	"golang.org/x/sys/unix"
)

const fixtureLaunchResource = "12345678-1234-1234-1234-123456789012"

func newLaunchFixture(t *testing.T) (int, string) {
	t.Helper()
	root := t.TempDir()
	fd, err := unix.Open(root, unix.O_DIRECTORY|unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	journal := filepath.Join(root, "var", "lib", "garm-capacity", fixtureLaunchResource)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(journal, protectedinit.ListenerLaunchIntentFile)
	body := `{"version":"protected-listener-launch-intent/v1","resource_id":"` + fixtureLaunchResource + `","manifest_sha256":"` + strings.Repeat("a", 64) + `","runner_agent_id":81,"observed_at":"` + time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano) + `"}` + "\n"
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return fd, file
}

func TestFixedLaunchReadbackKernelPathsAndMode(t *testing.T) {
	for _, name := range []string{"exact", "wrong-root-user", "wrong-root-group", "wrong-resource", "symlink-file", "symlink-parent", "hardlink", "private-file-mode", "writable-parent", "nonprivate-journal", "not-regular", "noncanonical", "other-resource-record", "oversize"} {
		t.Run(name, func(t *testing.T) {
			dir, file := newLaunchFixture(t)
			resource := fixtureLaunchResource
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			switch name {
			case "wrong-root-user":
				uid++
			case "wrong-root-group":
				gid++
			case "wrong-resource":
				resource = "../garm-capacity/" + resource
			case "symlink-file":
				other := file + ".real"
				if err := os.Rename(file, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, file); err != nil {
					t.Fatal(err)
				}
			case "symlink-parent":
				parent := filepath.Dir(file)
				if err := os.Rename(parent, parent+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(parent+".real", parent); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(file, file+".alias"); err != nil {
					t.Fatal(err)
				}
			case "private-file-mode":
				if err := os.Chmod(file, 0644); err != nil {
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(filepath.Dir(filepath.Dir(file)), 0775); err != nil {
					t.Fatal(err)
				}
			case "nonprivate-journal":
				if err := os.Chmod(filepath.Dir(file), 0755); err != nil {
					t.Fatal(err)
				}
			case "not-regular":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(file, 0600); err != nil {
					t.Fatal(err)
				}
			case "noncanonical", "other-resource-record", "oversize":
				b, e := os.ReadFile(file)
				if e != nil {
					t.Fatal(e)
				}
				switch name {
				case "noncanonical":
					b = append(b, '\n')
				case "other-resource-record":
					b = []byte(strings.Replace(string(b), fixtureLaunchResource, "23456789-1234-1234-1234-123456789012", 1))
				case "oversize":
					b = append(b, make([]byte, launchRecordMaxBytes)...)
				}
				if err := os.WriteFile(file, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, err := readFixedLaunchIntent(dir, resource, uid, gid)
			if name == "exact" {
				if err != nil || r.ResourceID != fixtureLaunchResource || r.RunnerAgentID != 81 {
					t.Fatal("exact held descriptor refused", err)
				}
			} else if !errors.Is(err, ErrCapsule) || r != (protectedinit.ListenerLaunchIntent{}) {
				t.Fatal("ambiguous record accepted", name, err)
			}
		})
	}
}

func TestLaunchRootMapRejectsUnknownOrHostRoot(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want uint32
	}{
		{"         0   1019216      65536\n", 1019216}, {" 0 100000 65536\n70000 200000 10000\n", 100000},
		{"", 0}, {"0 0 65536\n", 0}, {"1 1000 10\n", 0}, {"0 65534 1\n", 0}, {"0 10 0\n", 0}, {"0 10000 10\n0 20000 10\n", 0}, {"0 4294967295 10\n", 0}, {"0 100 32\njunk\n", 0},
	} {
		got, ok := launchRootMap([]byte(tc.wire))
		if got != tc.want || ok != (tc.want != 0) {
			t.Fatalf("%q mapped %d (%t), expected %d", tc.wire, got, ok, tc.want)
		}
	}
}

func TestLaunchReadbackNeverAdoptsAGuest(t *testing.T) {
	for _, c := range []CounterIdentity{{}, {guest: &guestKernel{pid: os.Getpid()}}, {guest: &guestKernel{closed: true}}} {
		if r, err := c.ReadProtectedLaunchIntent(context.Background(), fixtureLaunchResource); !errors.Is(err, ErrCapsule) || r != (protectedinit.ListenerLaunchIntent{}) {
			t.Fatal("unobserved guest returned a record")
		}
	}
}

func TestLaunchReadbackDoesNotFollowReplacementRoot(t *testing.T) {
	a, file := newLaunchFixture(t)
	root := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(file)))))
	// Linux permits a second descriptor for the original root, but the
	// caller must reject a substituted directory even at the same name.
	open := func() int {
		fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	b := open()
	if !sameLaunchRoot(a, b) {
		t.Fatal("original root identity unreadable")
	}
	old := t.TempDir() + "/original"
	if err := os.Rename(root, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if sameLaunchRoot(a, open()) {
		t.Fatal("substituted root reused the held identity")
	}
	r, err := readFixedLaunchIntent(a, fixtureLaunchResource, uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil || r.RunnerAgentID != 81 {
		t.Fatal("descriptor lost the original directory", err)
	}
}
