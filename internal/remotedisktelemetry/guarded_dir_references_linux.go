package remotedisktelemetry

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

// A successful unlink, close, and missing pathname do not on their own prove
// that no surviving handle pins the original storage: an O_PATH descriptor or a
// file handle can keep the unlinked inode referenced without ever conflicting
// with the write lease. verifyNoSurvivingBackingReferences positively
// establishes the absence of such references by scanning every host process
// descriptor table for a reference to the exact enrolled backing
// (device, inode) before the final unlink. The commissioned platform boundary
// (AppArmor traversal/O_PATH denial, BPF cgroup device denial, bounded CapBnd
// without CAP_DAC_READ_SEARCH, masked mount namespace) continuously prevents
// confined actors from obtaining one, and the write lease detects competing
// ordinary opens; this scan is the positive detection half of that proof. Any
// error keeps the slot charged.
const (
	defaultProcRoot  = "/proc"
	maxScanPIDs      = 8192
	maxScanFDsPerPID = 8192
)

func verifyNoSurvivingBackingReferences(procRoot string, selfPID int, want nativeidentity.DirMount) error {
	if procRoot == "" || selfPID <= 0 || want.Inode == 0 || (want.DeviceMajor == 0 && want.DeviceMinor == 0) {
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
		if err := scanPIDBackingReferences(procRoot, pid, want); err != nil {
			return err
		}
		scanned++
	}
	if scanned == 0 {
		return ErrGuardedDirObservation
	}
	return nil
}

func scanPIDBackingReferences(procRoot string, pid int, want nativeidentity.DirMount) error {
	fdDir, err := os.Open(fmt.Sprintf("%s/%d/fd", procRoot, pid))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		// Unreadable descriptor tables (for example ptrace-denied processes)
		// make absence unprovable; keep the slot charged.
		return ErrGuardedDirObservation
	}
	defer fdDir.Close()
	names, err := fdDir.Readdirnames(maxScanFDsPerPID + 1)
	if err != nil || len(names) > maxScanFDsPerPID {
		return ErrGuardedDirObservation
	}
	for _, name := range names {
		if _, err := strconv.Atoi(name); err != nil {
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
		match := unix.Statx(tfd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_DONT_SYNC,
			unix.STATX_TYPE|unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &st) == nil &&
			st.Ino == want.Inode && uint32(st.Dev_major) == want.DeviceMajor && uint32(st.Dev_minor) == want.DeviceMinor
		_ = unix.Close(tfd)
		if match {
			return ErrGuardedDirBusy
		}
	}
	return nil
}
