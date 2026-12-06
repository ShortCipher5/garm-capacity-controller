//go:build linux

package nativecapsule

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type adminSurface struct {
	Mount, RuntimeInode, DirectoryInode, SocketInode uint64
	ExportDevice                                     string
}

type confinement struct {
	mu            sync.Mutex
	surface       adminSurface
	failed        bool
	startupDigest string
	updatesImage  string
	imagesDigest  string
	owner         startupOwnerRecord
}

func (r *Running) checkLocalConfinement(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || r == nil || r.staged == nil || r.confinement == nil {
		return ErrCapsule
	}
	guard := r.confinement
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if guard.failed {
		return ErrCapsule
	}
	surface, err := r.sampleAdminSurface()
	if ctx.Err() != nil {
		return ErrCapsule
	}
	if err != nil || (guard.surface != (adminSurface{}) && surface != guard.surface) {
		// Before the first authenticated dial, the daemon may still be starting.
		// After the first pin, a missing or different boundary is permanent.
		guard.failed = guard.surface != (adminSurface{})
		return ErrCapsule
	}
	return nil
}

func (r *Running) bindAdminSurface(before adminSurface) bool {
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	after, err := r.sampleAdminSurface()
	if g.failed || err != nil || before != after || (g.surface != (adminSurface{}) && after != g.surface) {
		g.failed = g.surface != (adminSurface{})
		return false
	}
	g.surface = after
	return true
}

// The owner intentionally traverses this pathname as trusted host root.
// Capsule-private PID/mount namespaces hide it from other processes, and
// DAC restricts both directories to this capsule's mapped root. Nested runner
// roots have distinct mappings. No daemon admin fd is inherited by guests.
func (r *Running) sampleAdminSurface() (adminSurface, error) {
	p := r.staged.peer
	if p == nil || !p.Alive() || !r.staged.image.checkProcessRoot(p.PID()) {
		return adminSurface{}, ErrCapsule
	}
	proc := fmt.Sprintf("/proc/%d", p.PID())
	root, err := openMountRoot(proc + "/root")
	if err != nil {
		return adminSurface{}, ErrCapsule
	}
	defer root.Close()
	dir, err := unix.Openat2(int(root.Fd()), strings.TrimPrefix(RuntimeRoot, "/"), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return adminSurface{}, ErrCapsule
	}
	defer unix.Close(dir)
	admin, err := unix.Openat(dir, "incus", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return adminSurface{}, ErrCapsule
	}
	defer unix.Close(admin)
	var mount, inner, sock unix.Statx_t
	const statMask = unix.STATX_BASIC_STATS | unix.STATX_MNT_ID
	if unix.Statx(dir, "", unix.AT_EMPTY_PATH, statMask, &mount) != nil ||
		unix.Statx(admin, "", unix.AT_EMPTY_PATH, statMask, &inner) != nil ||
		unix.Statx(admin, "unix.socket", unix.AT_SYMLINK_NOFOLLOW, statMask, &sock) != nil ||
		!privateAdminStats(mount, inner, sock, p.UID(), p.GID()) {
		return adminSurface{}, ErrCapsule
	}
	var fs unix.Statfs_t
	const zfsMagic = 0x2fc12fc1
	const privateFlags = unix.ST_NODEV | unix.ST_NOSUID | unix.ST_NOEXEC
	if unix.Fstatfs(dir, &fs) != nil || fs.Type != zfsMagic || fs.Flags&privateFlags != privateFlags {
		return adminSurface{}, ErrCapsule
	}
	tunnels, err := r.staged.observeNspawnTunnels()
	if err != nil {
		return adminSurface{}, ErrCapsule
	}
	mounts, err := confinementRead(proc+"/mountinfo", 2<<20)
	if err != nil || !confinedMounts(string(mounts), mount.Mnt_id, r.storage.Record().Dataset+"/runtime", tunnels) {
		return adminSurface{}, ErrCapsule
	}
	var unique unix.Statx_t
	if unix.Statx(dir, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE, &unique) != nil ||
		unique.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || unique.Mnt_id == 0 {
		return adminSurface{}, ErrCapsule
	}
	var ns, view unix.Stat_t
	if unix.Stat(proc+"/ns/pid", &ns) != nil || unix.Stat(proc+"/root/proc/1/ns/pid", &view) != nil || ns.Ino != view.Ino || ns.Dev != view.Dev {
		return adminSurface{}, ErrCapsule
	}
	maps, err := confinementRead(proc+"/maps", 4<<20)
	if err != nil || !sealedCodeMaps(string(maps), r.staged.image.device) {
		return adminSurface{}, ErrCapsule
	}
	for _, table := range []string{"tcp", "tcp6"} {
		raw, err := confinementRead(proc+"/net/"+table, 4<<20)
		if err != nil || !onlyDNSListeners(string(raw), table, r.network.Policy().RunnerGateway()) {
			return adminSurface{}, ErrCapsule
		}
	}
	if !p.Alive() {
		return adminSurface{}, ErrCapsule
	}
	return adminSurface{unique.Mnt_id, mount.Ino, inner.Ino, sock.Ino, tunnels.exportDevice}, nil
}

func privateAdminStats(runtime, admin, socket unix.Statx_t, uid, gid uint32) bool {
	if uid == 0 || gid == 0 || runtime.Mnt_id == 0 {
		return false
	}
	for _, st := range []unix.Statx_t{runtime, admin, socket} {
		const mask = unix.STATX_INO | unix.STATX_UID | unix.STATX_GID | unix.STATX_MODE | unix.STATX_MNT_ID
		if st.Ino == 0 || st.Mask&mask != mask || st.Mnt_id != runtime.Mnt_id || st.Uid != uid || st.Gid != gid {
			return false
		}
	}
	return runtime.Mode == unix.S_IFDIR|0700 && admin.Mode == unix.S_IFDIR|0700 &&
		socket.Mode == unix.S_IFSOCK|0660 && socket.Nlink == 1
}

func confinedMounts(raw string, runtimeID uint64, dataset string, tunnels nspawnTunnels) bool {
	var runtime, proc, run, incoming, export bool
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, source := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 6 || len(source) != 3 || strings.Contains(fields[4], "\\") {
			return false
		}
		target := fields[4]
		options := "," + fields[5] + ","
		switch {
		case target == RuntimeRoot:
			if runtime || fields[0] != strconv.FormatUint(runtimeID, 10) ||
				source[0] != "zfs" || source[1] != dataset || fields[3] != "/" {
				return false
			}
			runtime = true
		case target == "/proc":
			if proc || source[0] != "proc" || fields[3] != "/" {
				return false
			}
			proc = true
		case target == "/run":
			if run || source[0] != "tmpfs" || fields[3] != "/" {
				return false
			}
			run = true
		case target == "/run/host/incoming":
			if incoming || source[0] != "tmpfs" || fields[2] != tunnels.incomingDevice ||
				fields[3] != tunnels.incomingRoot || !strings.Contains(options, ",ro,") {
				return false
			}
			incoming = true
		case target == "/run/host/unix-export":
			if export || source[0] != "tmpfs" || fields[2] != tunnels.exportDevice || fields[3] != "/" ||
				!strings.Contains(options, ",nodev,") || !strings.Contains(options, ",nosuid,") || !strings.Contains(options, ",noexec,") {
				return false
			}
			export = true
		case target == "/etc/machine-id":
			if !strings.Contains(options, ",ro,") || !strings.Contains(options, ",noexec,") {
				return false
			}
		case target == "/" || target == "/tmp" || target == "/dev" || target == "/sys":
		case target == "/sys/fs/bpf" || strings.HasPrefix(target, "/sys/fs/bpf/"):
			return false
		case strings.HasPrefix(target, RuntimeRoot+"/"), strings.HasPrefix(target, "/proc/"),
			strings.HasPrefix(target, "/sys/"), strings.HasPrefix(target, "/dev/"):
		case target == BootstrapSocket || target == "/run/host" || target == "/run/host/os-release":
		default:
			// In particular no mounts over executable, loader, library or
			// configuration paths in the pinned read-only root.
			return false
		}
	}
	return runtime && proc && run && incoming && export
}

func sealedCodeMaps(raw string, device uint64) bool {
	foundNative := false
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || len(fields[1]) != 4 {
			return false
		}
		if fields[1][2] != 'x' {
			continue
		}
		if len(fields) != 6 || fields[1][1] == 'w' {
			return false
		}
		path := fields[5]
		if path == "[vdso]" || path == "[vsyscall]" {
			continue
		}
		major, minor, ok := strings.Cut(fields[3], ":")
		maj, e1 := strconv.ParseUint(major, 16, 32)
		min, e2 := strconv.ParseUint(minor, 16, 32)
		inode, e3 := strconv.ParseUint(fields[4], 10, 64)
		if !ok || e1 != nil || e2 != nil || e3 != nil || inode == 0 ||
			unix.Mkdev(uint32(maj), uint32(min)) != device || !filepath.IsAbs(path) {
			return false
		}
		foundNative = foundNative || path == NativePath
	}
	return foundNative
}

func onlyDNSListeners(raw, table, gateway string) bool {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
		return false
	}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return false
		}
		if fields[3] != "0A" {
			continue
		}
		addr, port, ok := strings.Cut(fields[1], ":")
		dns, err := netip.ParsePrefix(gateway)
		b, decodeErr := hex.DecodeString(addr)
		if !ok || table != "tcp" || port != "0035" || err != nil || !dns.Addr().Is4() || decodeErr != nil || len(b) != 4 ||
			netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}) != dns.Addr() {
			return false
		}
	}
	return true
}

func confinementRead(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrCapsule
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, ErrCapsule
	}
	return raw, nil
}
