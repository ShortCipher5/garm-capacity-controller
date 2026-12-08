//go:build linux

package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"golang.org/x/sys/unix"
)

func installedObserverNoNewPrivileges() bool {
	value, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	return err == nil && value == 1
}

func installedObserverProcess() bool {
	const serviceID = observerpressureowner.CollectorUID
	ru, eu, su := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	groups, err := unix.Getgroups()
	if ru != serviceID || eu != serviceID || su != serviceID || rg != serviceID || eg != serviceID || sg != serviceID ||
		err != nil || len(groups) != 0 || !installedObserverNoNewPrivileges() {
		return false
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	return unix.Capget(&hdr, &caps[0]) == nil && caps == ([2]unix.CapUserData{})
}

// The root-owned parents exclude path replacement by the collector. Verify
// the kernel's read-only mount on the actual file, including nested mounts.
func installedObserverFile(path string, uid uint32, permissions uint32) error {
	bad := gatewayrpc.ErrConfiguration
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return bad
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return bad
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 ||
		st.Uid != uid || st.Mode != unix.S_IFREG|permissions || st.Nlink != 1 || st.Size <= 0 {
		return bad
	}
	return nil
}

func installedObserverInputs(path string) error {
	for _, input := range []string{path, observerPressureDeploymentEnvelopePath, observerPressureDeploymentManifestPath, observerPressureDeploymentBundlePath} {
		if err := installedObserverFile(input, observerpressureowner.CollectorUID, 0600); err != nil {
			return err
		}
	}
	return installedObserverFile(observerPressureOperatorTrustPath, 0, 0444)
}

func installedObserverConfigFiles(c observerDashboardConfig) error {
	roles, err := observerDashboardTLSPlan(c)
	if err != nil || len(c.WholeHostKeyFiles) > 8 {
		return gatewayrpc.ErrConfiguration
	}
	files := []string{c.TokenFile}
	for _, role := range roles {
		files = append(files, role.files.CA, role.files.Certificate, role.files.Key)
	}
	for _, key := range c.WholeHostKeyFiles {
		files = append(files, key)
	}
	for _, path := range files {
		if err := installedObserverFile(path, observerpressureowner.CollectorUID, 0600); err != nil {
			return err
		}
	}
	return nil
}
