//go:build linux

package dircapsule

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func (c *capsule) networkInode() uint64 {
	var st unix.Stat_t
	if unix.Fstat(int(c.netns.Fd()), &st) != nil {
		return 0
	}
	return st.Ino
}

func (c *capsule) sameNetworkNamespace() bool {
	cur, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", c.pid))
	if err != nil {
		return false
	}
	defer cur.Close()
	return sameNamespace(int(cur.Fd()), int(c.netns.Fd()))
}

// An idmapped bind has a new mount ID. The allocated loop device and the
// source inode must still be the original ones inside the paused capsule.
func (c *capsule) checkExt4Export(expected nativeidentity.DirMount) error {
	path := fmt.Sprintf("/proc/%d/root%s", c.pid, StoragePath)
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open paused capsule ext4 export: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC ||
		st.Ino != expected.Inode || unix.Major(st.Dev) != expected.DeviceMajor || unix.Minor(st.Dev) != expected.DeviceMinor || !c.alive() {
		return ErrAttachment
	}
	mountInfo, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", c.pid))
	if err != nil || !privateCapsuleExport(string(mountInfo)) || !c.alive() {
		return ErrAttachment
	}
	return nil
}

func privateCapsuleExport(mountInfo string) bool {
	found := false
	for line := range strings.SplitSeq(mountInfo, "\n") {
		row := strings.Fields(line)
		if len(row) < 5 || row[4] != StoragePath {
			continue
		}
		separator := slices.Index(row, "-")
		if found || separator < 6 || separator+1 >= len(row) || row[separator+1] != "ext4" {
			return false
		}
		for _, option := range row[6:separator] {
			if strings.HasPrefix(option, "shared:") || strings.HasPrefix(option, "master:") || strings.HasPrefix(option, "propagate_from:") {
				return false
			}
		}
		found = true
	}
	return found
}

func (c *capsule) dialNative(ctx context.Context, _, _ string) (net.Conn, error) {
	if !c.alive() || !c.sameNetworkNamespace() {
		return nil, ErrAttachment
	}
	dialer := net.Dialer{Timeout: time.Second}
	socket := fmt.Sprintf("/proc/%d/root%s", c.pid, SocketPath)
	raw, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	uc, ok := raw.(*net.UnixConn)
	if !ok {
		raw.Close()
		return nil, ErrAttachment
	}
	cred, err := peerCredentials(uc)
	if err != nil || cred == nil || int(cred.Pid) != c.pid || cred.Uid != c.mappedUID || !c.alive() {
		raw.Close()
		return nil, ErrAttachment
	}
	return raw, nil
}

// The original paused PID must exec the reviewed native image. Matching a
// socket path, a replacement process, or application-provided TLS name cannot
// activate the proof issuer.
func (c *capsule) waitNative(ctx context.Context, config Config) error {
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tr := &http.Transport{DialContext: c.dialNative, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	for c.alive() {
		executable, err := os.Open(fmt.Sprintf("/proc/%d/exe", c.pid))
		if err == nil {
			verified := verifyFile(executable, config.Host.NativeSHA256)
			executable.Close()
			if verified == nil && nativeapi.CheckDirCapsuleIdentity(wait, tr, config.Allocation, config.LXCVersion) == nil {
				return nil
			}
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("verify pinned Incus executable, Unix peer and original identity in capsule: %w", ErrAttachment)
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("capsule exited before pinned Incus identity (inspect nspawn/idmapped mount and nested Incus diagnostics): %w", ErrAttachment)
}

// The capsule runs in a guardian-created scope beneath the independently
// BPF-fenced slice. The original guest path is relative to the scope root.
func capsuleCgroup(pid int, slice string) (string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	row := strings.TrimSuffix(string(raw), "\n")
	path := "/sys/fs/cgroup" + strings.TrimPrefix(row, "0::")
	if err != nil || !strings.HasPrefix(row, "0::/") || strings.Contains(row, "\n") ||
		filepath.Clean(path) != path || !strings.HasPrefix(path, slice+"/") {
		return "", ErrAttachment
	}
	path = strings.TrimSuffix(path, "/init.scope")
	scope := strings.TrimPrefix(path, slice+"/")
	if !strings.HasSuffix(scope, ".scope") || strings.Contains(scope, "/") {
		return "", ErrAttachment
	}
	return path, nil
}
