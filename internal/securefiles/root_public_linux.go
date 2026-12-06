//go:build linux

package securefiles

import (
	"io"
	"os"
	"path"
	"strings"
	"syscall"
)

const maxRootPublicRecordBytes = 4 << 10

// ReadRootPublicRecord reads a small public, root-provisioned record, not
// a service-owned secret. Callers must use a fixed deployment path rather
// than a path chosen by untrusted config or environment. Every component
// must be root-owned, no symlinks are accepted, and directories must not be
// group/other writable. The final record must be a regular 0444 file. Root,
// the kernel, and the mount namespace remain part of the trust boundary.
func ReadRootPublicRecord(absolutePath string) ([]byte, error) {
	if len(absolutePath) > 4096 || absolutePath == "/" || !path.IsAbs(absolutePath) ||
		path.Clean(absolutePath) != absolutePath || strings.ContainsRune(absolutePath, 0) {
		return nil, ErrFile
	}
	parts := strings.Split(strings.TrimPrefix(absolutePath, "/"), "/")
	root, err := syscall.Open("/", publicRecordDirFlags, 0)
	if err != nil {
		return nil, ErrFile
	}
	defer syscall.Close(root)
	return readPublicRecordAt(root, parts, 0)
}

const publicRecordDirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func isPublicRecordDir(fd int, owner uint32) bool {
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil && st.Uid == owner &&
		st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Mode&0022 == 0
}

func readPublicRecordAt(root int, parts []string, owner uint32) ([]byte, error) {
	if len(parts) == 0 || len(parts) > 32 || !isPublicRecordDir(root, owner) {
		return nil, ErrFile
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || len(part) > 255 || strings.ContainsAny(part, "/\x00") {
			return nil, ErrFile
		}
	}
	dir := root
	defer func() {
		if dir != root {
			_ = syscall.Close(dir)
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		next, err := syscall.Openat(dir, part, publicRecordDirFlags, 0)
		if err != nil {
			return nil, ErrFile
		}
		if !isPublicRecordDir(next, owner) {
			_ = syscall.Close(next)
			return nil, ErrFile
		}
		if dir != root {
			_ = syscall.Close(dir)
		}
		dir = next
	}
	fd, err := syscall.Openat(dir, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, ErrFile
	}
	file := os.NewFile(uintptr(fd), "root-public-record")
	defer file.Close()
	var before, after syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Uid != owner ||
		before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&07777 != 0444 ||
		before.Size <= 0 || before.Size > maxRootPublicRecordBytes {
		return nil, ErrFile
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRootPublicRecordBytes+1))
	if err != nil || len(data) > maxRootPublicRecordBytes || int64(len(data)) != before.Size ||
		syscall.Fstat(fd, &after) != nil || before.Ctim != after.Ctim || before.Mtim != after.Mtim ||
		before.Size != after.Size || before.Mode != after.Mode || before.Uid != after.Uid {
		return nil, ErrFile
	}
	return data, nil
}
