package remotedisktelemetry

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

// A successful unlink, close, and missing pathname do not on their own prove
// that no surviving handle or mapping pins the original storage: an O_PATH
// descriptor, an inherited handle, or a surviving mmap after close(fd) can
// keep the unlinked inode referenced.
//
// Continuous exclusion throughout the allocation's lifetime for confined
// non-platform actors is enforced by the commissioned platform boundary
// (enforcing AppArmor profiles denying backing paths and loop/DM devices,
// pinned BPF cgroup device filter, bounded CapBnd without CAP_DAC_READ_SEARCH,
// masked backing mount in a private mount namespace, and root-only ownership).
// Unconfined host root outside confined units and the kernel remain trusted
// platform components.
//
// verifyNoSurvivingBackingReferences is the point-in-time corroborating scan
// run immediately before the final unlink (not a claim of continuous exclusion
// by itself). It inspects every other host process's descriptor table
// (/proc/<pid>/fd) and file-backed virtual memory mappings (/proc/<pid>/maps)
// for the exact enrolled backing (device, inode). Any unreadable table,
// malformed/truncated maps file, or failed/incomplete statx metadata check
// fails closed with ErrGuardedDirObservation and keeps the slot charged.
const (
	defaultProcRoot          = "/proc"
	maxScanPIDs              = 8192
	maxScanFDsPerPID         = 8192
	maxScanMapsBytes         = 4 << 20
	maxScanMapLines          = 65536
	requiredBackingStatxMask = unix.STATX_TYPE | unix.STATX_INO
)

func defaultBackingStatxFD(fd int, st *unix.Statx_t) error {
	return unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC,
		requiredBackingStatxMask, st)
}

// VerifyUnusedBackingReferences checks host processes and this process's
// own descriptors and mappings. ownedFD is the caller's sole pinned descriptor
// during withdrawal, or -1 after its final close. The independent exclusion
// boundary and the backing write lease must remain in force during unlink.
func VerifyUnusedBackingReferences(want nativeidentity.DirMount, ownedFD int) error {
	self := os.Getpid()
	if err := verifyNoSurvivingBackingReferences(defaultProcRoot, self, want); err != nil {
		return err
	}
	if err := scanPIDBackingReferencesExcept(defaultProcRoot, self, want, defaultBackingStatxFD, ownedFD); err != nil {
		return err
	}
	return scanPIDBackingMappings(defaultProcRoot, self, want)
}

func verifyNoSurvivingBackingReferences(procRoot string, selfPID int, want nativeidentity.DirMount) error {
	return verifyNoSurvivingBackingReferencesWith(procRoot, selfPID, want, defaultBackingStatxFD)
}

func verifyNoSurvivingBackingReferencesWith(procRoot string, selfPID int, want nativeidentity.DirMount,
	statxFn func(fd int, st *unix.Statx_t) error) error {
	if procRoot == "" || selfPID <= 0 || statxFn == nil || want.Inode == 0 || (want.DeviceMajor == 0 && want.DeviceMinor == 0) {
		return ErrGuardedDirObservation
	}
	entries, err := os.Open(procRoot)
	if err != nil {
		return ErrGuardedDirObservation
	}
	defer entries.Close()
	names, err := entries.Readdirnames(maxScanPIDs + 1)
	if err != nil || len(names) > maxScanPIDs {
		return ErrGuardedDirObservation
	}
	scanned := 0
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		if err := scanPIDBackingReferences(procRoot, pid, want, statxFn); err != nil {
			return err
		}
		if err := scanPIDBackingMappings(procRoot, pid, want); err != nil {
			return err
		}
		scanned++
	}
	if scanned == 0 {
		return ErrGuardedDirObservation
	}
	return nil
}

func scanPIDBackingReferences(procRoot string, pid int, want nativeidentity.DirMount,
	statxFn func(fd int, st *unix.Statx_t) error) error {
	return scanPIDBackingReferencesExcept(procRoot, pid, want, statxFn, -1)
}

func scanPIDBackingReferencesExcept(procRoot string, pid int, want nativeidentity.DirMount,
	statxFn func(fd int, st *unix.Statx_t) error, ownedFD int) error {
	fdDir, err := os.Open(fmt.Sprintf("%s/%d/fd", procRoot, pid))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return nil
		}
		// Unreadable descriptor tables (for example ptrace-denied processes)
		// make absence unprovable; keep the slot charged.
		return ErrGuardedDirObservation
	}
	defer fdDir.Close()
	// A successfully opened descriptor table may be empty, as for a kernel
	// thread. Readdirnames with a positive limit reports that as io.EOF.
	names, err := fdDir.Readdirnames(maxScanFDsPerPID + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return nil
		}
		return ErrGuardedDirObservation
	}
	if len(names) > maxScanFDsPerPID {
		return ErrGuardedDirObservation
	}
	for _, name := range names {
		if n, err := strconv.Atoi(name); err != nil || n == ownedFD {
			continue
		}
		// /proc/<pid>/fd/<n> is a magic link: it must resolve to the target
		// descriptor's file. O_PATH cannot perform I/O, so following it is
		// safe even for untrusted descriptor targets.
		tfd, err := unix.Openat2(int(fdDir.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC})
		if err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
				continue
			}
			return ErrGuardedDirObservation
		}
		var st unix.Statx_t
		statErr := statxFn(tfd, &st)
		_ = unix.Close(tfd)
		// Once Openat2 returns a live descriptor, a failed or incomplete Statx
		// means we failed to prove non-match; hold the slot rather than treating
		// an unproven descriptor as safe.
		if statErr != nil || st.Mask&requiredBackingStatxMask != requiredBackingStatxMask {
			return ErrGuardedDirObservation
		}
		if st.Ino == want.Inode && uint32(st.Dev_major) == want.DeviceMajor && uint32(st.Dev_minor) == want.DeviceMinor {
			return ErrGuardedDirBusy
		}
	}
	return nil
}

func scanPIDBackingMappings(procRoot string, pid int, want nativeidentity.DirMount) error {
	mapsFile, err := os.Open(fmt.Sprintf("%s/%d/maps", procRoot, pid))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return nil
		}
		// Unreadable /proc/<pid>/maps makes absence of surviving mappings
		// unprovable; keep the slot charged.
		return ErrGuardedDirObservation
	}
	defer mapsFile.Close()
	raw, err := io.ReadAll(io.LimitReader(mapsFile, maxScanMapsBytes+1))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			return nil
		}
		return ErrGuardedDirObservation
	}
	if len(raw) > maxScanMapsBytes {
		return ErrGuardedDirObservation
	}
	lines := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			continue
		}
		lines++
		if lines > maxScanMapLines {
			return ErrGuardedDirObservation
		}
		// Format: addr perms offset dev_major:dev_minor inode [pathname]
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return ErrGuardedDirObservation
		}
		majorHex, minorHex, ok := strings.Cut(fields[3], ":")
		if !ok || majorHex == "" || minorHex == "" {
			return ErrGuardedDirObservation
		}
		major, err1 := strconv.ParseUint(majorHex, 16, 32)
		minor, err2 := strconv.ParseUint(minorHex, 16, 32)
		ino, err3 := strconv.ParseUint(fields[4], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return ErrGuardedDirObservation
		}
		if ino != 0 && ino == want.Inode && uint32(major) == want.DeviceMajor && uint32(minor) == want.DeviceMinor {
			return ErrGuardedDirBusy
		}
	}
	return nil
}
