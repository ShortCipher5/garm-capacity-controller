//go:build linux

package dirphysicalinventory

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"golang.org/x/sys/unix"
)

// Synthetic kernel observations, never installed evidence.
func pilot(controls bool) (dircustody.OnboardingConfig, map[string]string, string) {
	c := dircustody.OnboardingConfig{HostMode: dircustody.HostModeDedicated, BackingDirectory: "/runner/back"}
	loops := map[string]string{}
	body := ""
	roles := []string{"runtime"}
	if controls {
		roles = append(roles, "sealed-c", "sealed-d", "sealed-e")
	}
	for i, role := range roles {
		idx := uint32((i + len(roles) - 1) % len(roles))
		m := medium{Role: role, Device: 2049, Inode: uint64(i + 100), Loop: idx, DiskSequence: uint64(i + 10), Options: "rw,relatime", SuperOptions: "rw", Root: dircustody.MountIdentitySnapshot{Path: "/control/" + role, Exists: true, MountID: uint64(500 + i), Inode: 2, DeviceMajor: 7, DeviceMinor: idx}}
		if i == 0 {
			m.Root.Path = "/var/lib/garm-dir-egress-authority/runtime"
			m.Backing = "/build/runtime.raw"
			m.Options = "ro,nosuid,nodev,relatime"
			m.SuperOptions = "ro"
			m.Manifest = "/approved/manifest.json"
			m.ManifestSHA = strings.Repeat("e", 64)
			m.ImageSHA = strings.Repeat("f", 64)
			m.LoopFlags = unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR
		} else {
			m.Backing = "/media/" + role + "/control.ext4"
			m.Admin = m.Root.Path + "/admin"
			m.IntentSHA = strings.Repeat(fmt.Sprint(i), 64)
			m.IntentInode = 40
			m.DatabaseInode = 41
			m.BaseInodes = [3]uint64{42, 43, 44}
		}
		c.FixedMedia = append(c.FixedMedia, m)
		c.PreservedBootMounts = append(c.PreservedBootMounts, m.Root.Path)
		loops[m.Backing] = fmt.Sprintf("loop%d", idx)
		body += fmt.Sprintf("%d 1 7:%d / %s %s - ext4 /dev/loop%d %s\n", i+31, idx, m.Root.Path, m.Options, idx, m.SuperOptions)
	}
	return c, loops, body
}

func TestPilotStorageLifecycle(t *testing.T) {
	for _, controls := range []bool{false, true} {
		c, loops, body := pilot(controls)
		if err := c.CheckFixedMedia(); err != nil {
			t.Fatal(err)
		}
		mounts := map[string]bool{"/runner/source": false}
		if matchStorage(nil, mounts, c.FixedMedia, loops, []byte(body)) != nil {
			t.Fatal("unborn")
		}
		path := "/runner/back/original"
		active := map[string]allocationLoop{path: {4, 2049, 900, "/runner/source", false}}
		mounts["/runner/source"] = true
		loops[path] = "loop4"
		charged := []byte(body + "99 1 7:4 / /runner/source rw - ext4 /dev/loop4 rw\n")
		if matchStorage(active, mounts, c.FixedMedia, loops, charged) != nil {
			t.Fatal("charged")
		}
		if matchStorage(nil, mounts, c.FixedMedia, loops, charged) == nil {
			t.Fatal("unaccounted runner")
		}
		a := active[path]
		a.inode = c.FixedMedia[0].Inode
		active[path] = a
		if matchStorage(active, mounts, c.FixedMedia, loops, charged) == nil {
			t.Fatal("runner aliases runtime")
		}
		delete(loops, path)
		if matchStorage(active, mounts, c.FixedMedia, loops, charged) == nil {
			t.Fatal("missing runner")
		}
		mounts["/runner/source"] = false
		if matchStorage(nil, mounts, c.FixedMedia, loops, charged) == nil || matchStorage(nil, mounts, c.FixedMedia, loops, []byte(body)) != nil {
			t.Fatal("withdrawn media")
		}
	}
}

func TestStaticDrift(t *testing.T) {
	c, loops, body := pilot(true)
	m := c.FixedMedia[0]
	for _, edit := range []func(map[string]string){
		func(l map[string]string) { delete(l, m.Backing) },
		func(l map[string]string) { l["/unknown"] = "loop6" },
		func(l map[string]string) { l[m.Backing] = "loop0" },
		func(l map[string]string) { delete(l, m.Backing); l["/wrong"] = "loop3" },
	} {
		l := maps.Clone(loops)
		edit(l)
		if matchStorage(nil, nil, c.FixedMedia, l, []byte(body)) == nil {
			t.Fatal(l)
		}
	}
	first, rest, _ := strings.Cut(body, "\n")
	for _, bad := range []string{rest, body + first + "\n", strings.Replace(body, "ro,nosuid", "rw,nosuid", 1), strings.Replace(body, "nodev", "dev", 1), strings.Replace(body, "ext4", "xfs", 1), strings.Replace(body, "/dev/loop3", "/dev/loop2", 1), strings.Replace(body, "7:0", "7:1", 1), strings.Replace(body, " / ", " /sub ", 1), body + "101 2 7:0 / /alias rw - ext4 /dev/loop0 rw\n", body + "101 2 0:1 / /control/sealed-e/nested rw - tmpfs tmpfs rw\n", body + "101 2 8:1 /build/runtime.raw /alias rw - ext4 /dev/disk rw\n"} {
		if matchStorage(nil, nil, c.FixedMedia, loops, []byte(bad)) == nil {
			t.Fatal(bad)
		}
	}
	if matchStorage(nil, nil, nil, loops, []byte(body)) == nil {
		t.Fatal("uncommissioned loops")
	}
}

func TestFixedCommitment(t *testing.T) {
	for _, edit := range []func(*dircustody.OnboardingConfig){
		func(c *dircustody.OnboardingConfig) { c.FixedMedia = c.FixedMedia[:3] },
		func(c *dircustody.OnboardingConfig) { c.PreservedBootMounts = c.PreservedBootMounts[1:] },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[0].Options = "rw,nodev,nosuid" },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[0].LoopFlags = 0 },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[3].IntentSHA = "" },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[2].Role = "other" },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[1].Admin = "/elsewhere" },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[2].Inode = c.FixedMedia[0].Inode },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[1].BaseInodes[0] = 0 },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[2].Root.MountID = c.FixedMedia[1].Root.MountID },
		func(c *dircustody.OnboardingConfig) { c.FixedMedia[0].Backing = "/runner/back/runtime.raw" },
	} {
		c, _, _ := pilot(true)
		old := c.Digest()
		edit(&c)
		if old == c.Digest() || c.CheckFixedMedia() == nil {
			t.Fatal(c)
		}
	}
}

func TestOriginalLoopAndRuntimeBytes(t *testing.T) {
	c, _, _ := pilot(false)
	m := c.FixedMedia[0]
	orig := unix.LoopInfo64{Device: m.Device, Inode: m.Inode, Number: m.Loop, Flags: m.LoopFlags}
	if !loopMatches(m, &orig) {
		t.Fatal("original")
	}
	for _, edit := range []func(*unix.LoopInfo64){
		func(l *unix.LoopInfo64) { l.Device++ }, func(l *unix.LoopInfo64) { l.Inode++ }, func(l *unix.LoopInfo64) { l.Number++ }, func(l *unix.LoopInfo64) { l.Flags = 0 }, func(l *unix.LoopInfo64) { l.Offset = 1 }, func(l *unix.LoopInfo64) { l.Sizelimit = 512 },
	} {
		l := orig
		edit(&l)
		if loopMatches(m, &l) {
			t.Fatal(l)
		}
	}
	m.Backing = filepath.Join(t.TempDir(), "runtime.raw")
	raw := []byte("image")
	if err := os.WriteFile(m.Backing, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(m.Backing, &st); err != nil {
		t.Fatal(err)
	}
	m.Device = uint64(st.Dev)
	m.Inode = st.Ino
	m.ImageSHA = fmt.Sprintf("%x", sha256.Sum256(raw))
	if verifyImage(context.Background(), m, 5) != nil {
		t.Fatal("original image")
	}
	if err := os.WriteFile(m.Backing, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyImage(context.Background(), m, 5) == nil {
		t.Fatal("modified image")
	}
}

func TestAllRoutesRequireSameFixedEvidence(t *testing.T) {
	c, _, _ := pilot(true)
	r := Route{Onboard: c, NativeSHA: "daemon", StageSHA: "stage", LXCVersion: "version", Mount: "/runner/source", Backing: "/runner/back", Root: "/runner/state", Storage: "/runner/reserve", OwnerJournal: "/runner/owner"}
	r.Source.HandoffDirectory = "/runner/handoff"
	h := Host{Routes: []Route{r, r}}
	if h.CheckMediaRoutes() != nil {
		t.Fatal("matching routes")
	}
	for _, edit := range []func(*Route){
		func(b *Route) { b.Onboard.FixedMedia = nil },
		func(b *Route) { b.NativeSHA = "different" },
		func(b *Route) { b.StageSHA = "different" },
		func(b *Route) { b.LXCVersion = "different" },
		func(b *Route) { b.Mount = c.FixedMedia[0].Root.Path + "/nested" },
		func(b *Route) { b.OwnerJournal = c.FixedMedia[3].Root.Path },
	} {
		h.Routes[1] = r
		edit(&h.Routes[1])
		if h.CheckMediaRoutes() == nil {
			t.Fatal("inconsistent route")
		}
	}
}
