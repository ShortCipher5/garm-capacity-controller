//go:build linux

package nativedevice

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// GuestBoundary retains the pinned device policy below the capsule-wide filter.
// Only the daemon and its trusted helpers can open the ZFS control device.
type GuestBoundary struct {
	parent Boundary
	record Record
}

// RestrictGuests installs the second filter in the exact new guests partition
// while it is still empty, before the launcher can create any process there.
func (b Boundary) RestrictGuests(ctx context.Context, birth, journal string, inode uint64) (GuestBoundary, error) {
	id, err := hex.DecodeString(birth)
	if err != nil || len(id) != 32 || birth != hex.EncodeToString(id) ||
		filepath.Base(journal) != birth || secure(journal) != nil || b.Recheck(ctx) != nil {
		return GuestBoundary{}, ErrDevice
	}
	fd, err := b.guestGroup(birth, inode)
	if err != nil {
		return GuestBoundary{}, ErrDevice
	}
	defer unix.Close(fd)
	groupPath := filepath.Join("/proc/self/fd", strconv.Itoa(fd))
	entries, err := os.ReadDir(groupPath)
	if err != nil {
		return GuestBoundary{}, ErrDevice
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return GuestBoundary{}, ErrDevice
		}
	}
	procs, err := os.ReadFile(filepath.Join(groupPath, "cgroup.procs"))
	if err != nil || len(procs) != 0 {
		return GuestBoundary{}, ErrDevice
	}
	raw := deviceProgram(commonDevices())
	parent := b.Record()
	rec := Record{ID: birth, ProgramSHA256: digest(raw), CgroupID: inode,
		NamespaceID: parent.NamespaceID, ZFSMajor: parent.ZFSMajor, ZFSMinor: parent.ZFSMinor,
		PinPath: filepath.Join(filepath.Dir(parent.PinPath), "guest-devices-"+birth)}
	intent, _ := json.Marshal(rec)
	if writeNew(filepath.Join(journal, "guest-devices-intent.json"), intent) != nil {
		return GuestBoundary{}, ErrDevice
	}
	prog, err := load(raw)
	if err != nil {
		return GuestBoundary{}, err
	}
	defer unix.Close(prog)
	pi, err := info(prog, 16)
	if err != nil || binary.LittleEndian.Uint32(pi) != unix.BPF_PROG_TYPE_CGROUP_DEVICE {
		return GuestBoundary{}, ErrDevice
	}
	rec.ProgramID = binary.LittleEndian.Uint32(pi[4:])
	lf, err := link(prog, fd)
	if err != nil {
		return GuestBoundary{}, err
	}
	defer unix.Close(lf)
	li, err := info(lf, 32)
	if err != nil {
		return GuestBoundary{}, err
	}
	rec.LinkID = binary.LittleEndian.Uint32(li[4:])
	if rec.ProgramID == 0 || rec.LinkID == 0 || !matchesLink(li, rec.ProgramID, rec.LinkID, inode) ||
		pin(lf, rec.PinPath) != nil || os.Chmod(rec.PinPath, 0600) != nil {
		return GuestBoundary{}, ErrDevice
	}
	g := GuestBoundary{b, rec}
	complete, _ := json.Marshal(rec)
	if g.Recheck(ctx) != nil || writeNew(filepath.Join(journal, "guest-devices-complete.json"), complete) != nil {
		return GuestBoundary{}, ErrDevice
	}
	return g, nil
}

func (b Boundary) guestGroup(birth string, inode uint64) (int, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
	capsule, err := unix.Openat(int(b.state.group.Fd()), "capsule-"+birth, flags, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(capsule)
	fd, err := unix.Openat(capsule, "guests", flags, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Ino != inode ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		unix.Close(fd)
		return -1, ErrDevice
	}
	return fd, nil
}

func (g GuestBoundary) Record() Record { return g.record }

func (g GuestBoundary) Recheck(ctx context.Context) error {
	if g.record.ProgramID == 0 || g.parent.Recheck(ctx) != nil {
		return ErrDevice
	}
	fd, err := g.parent.guestGroup(g.record.ID, g.record.CgroupID)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	pin, err := get(g.record.PinPath)
	if err != nil {
		return err
	}
	defer unix.Close(pin)
	li, err := info(pin, 32)
	if err != nil || !matchesLink(li, g.record.ProgramID, g.record.LinkID, g.record.CgroupID) ||
		!effective(fd, g.record.ProgramID) || !effective(fd, g.parent.Record().ProgramID) {
		return ErrDevice
	}
	return ctx.Err()
}
