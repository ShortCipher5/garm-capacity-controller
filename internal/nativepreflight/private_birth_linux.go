//go:build linux

package nativepreflight

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"golang.org/x/sys/unix"
)

const freshBirthRequirement = "private root-owned artifact registry; no prior birth markers or existing artifact mount path; never clear old state"

// inspectFreshPrivateBirth reads fixed prerequisites only. Observed absence is
// a point-in-time result, not a reserve operation, an exclusive writer fence,
// license to clean up, or permission to start a domain. This helper is not a
// command or startup gate.
func inspectFreshPrivateBirth(ctx context.Context) (Check, error) {
	if ctx == nil {
		return Check{}, unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return Check{}, err
	}
	if os.Geteuid() != 0 {
		return freshBirthResult("private_birth_paths_unavailable"), nil
	}
	return readFreshPrivateBirth(ctx, openPrivateBirthDirectory, privateBirthEntry, unix.Close)
}

func freshBirthResult(reason string) Check {
	state := "missing_or_unsupported"
	if reason == "fresh_birth_paths_observed" {
		state = "observed_prerequisite_only"
	}
	return Check{Name: "private_birth_paths", State: state, Observed: reason, Required: freshBirthRequirement}
}

func readFreshPrivateBirth(ctx context.Context, open func(string, bool) (int, error), entry func(int, string) (bool, error), closeFD func(int) error) (Check, error) {
	if ctx == nil {
		return Check{}, unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return Check{}, err
	}
	registry, err := open(nativezfs.ArtifactRegistry, true)
	if err != nil {
		return freshBirthResult("private_birth_registry_unavailable"), nil
	}
	defer closeFD(registry)
	for _, marker := range []string{"attempt.json", "complete.json"} {
		present, err := entry(registry, marker)
		if err != nil {
			return freshBirthResult("private_birth_paths_unavailable"), nil
		}
		if present {
			return freshBirthResult("prior_birth_state_present"), nil
		}
	}
	mountParent, err := open(filepath.Dir(nativezfs.ArtifactMount), false)
	if err != nil {
		return freshBirthResult("private_birth_paths_unavailable"), nil
	}
	defer closeFD(mountParent)
	present, err := entry(mountParent, filepath.Base(nativezfs.ArtifactMount))
	if err != nil {
		return freshBirthResult("private_birth_paths_unavailable"), nil
	}
	if err := ctx.Err(); err != nil {
		return Check{}, err
	}
	if present {
		return freshBirthResult("artifact_mount_path_occupied"), nil
	}
	return freshBirthResult("fresh_birth_paths_observed"), nil
}

func birthDirectoryMode(st unix.Stat_t, private bool) bool {
	return st.Uid == 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR &&
		st.Mode&07022 == 0 && (!private || st.Mode&0777 == 0700)
}

// The fixed absolute paths are traversed one directory at a time. No lstat +
// reopen on an unchecked name; no symlink component or non-root/writable
// ancestor is followed.
func openPrivateBirthDirectory(path string, private bool) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, unix.EINVAL
	}
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i := 0; ; i++ {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil || !birthDirectoryMode(st, private && i == len(parts)) {
			unix.Close(fd)
			return -1, unix.EPERM
		}
		if i == len(parts) {
			return fd, nil
		}
		next, err := unix.Openat(fd, parts[i], flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
}

func privateBirthEntry(fd int, name string) (bool, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return false, unix.EINVAL
	}
	var st unix.Stat_t
	err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	// Any extant directory entry blocks, including a symlink, mounted
	// directory, unreadable file or wrong object type. Read no marker bytes.
	return err == nil, err
}
