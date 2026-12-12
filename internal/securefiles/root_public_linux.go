//go:build linux

package securefiles

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path"
	"path/filepath"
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
	return readRootPublicRecord(absolutePath, maxRootPublicRecordBytes)
}

// ReadRootPublicGeneration permits the bounded public platform enrollment record.
func ReadRootPublicGeneration(absolutePath string) ([]byte, error) {
	return readRootPublicRecord(absolutePath, 16384)
}

func readRootPublicRecord(absolutePath string, maximum int) ([]byte, error) {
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
	return readPublicRecordAtLimit(root, parts, 0, maximum)
}

const publicRecordDirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func isPublicRecordDir(fd int, owner uint32) bool {
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil && st.Uid == owner &&
		st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Mode&0022 == 0
}

func readPublicRecordAt(root int, parts []string, owner uint32) ([]byte, error) {
	return readPublicRecordAtLimit(root, parts, owner, maxRootPublicRecordBytes)
}
func readPublicRecordAtLimit(root int, parts []string, owner uint32, maximum int) ([]byte, error) {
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
	if errors.Is(err, syscall.ENOENT) {
		return nil, errors.Join(ErrFile, os.ErrNotExist)
	}
	if err != nil {
		return nil, ErrFile
	}
	file := os.NewFile(uintptr(fd), "root-public-record")
	defer file.Close()
	var before, after syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Uid != owner ||
		before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&07777 != 0444 ||
		before.Size <= 0 || before.Size > int64(maximum) {
		return nil, ErrFile
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) > maximum || int64(len(data)) != before.Size ||
		syscall.Fstat(fd, &after) != nil || before.Ctim != after.Ctim || before.Mtim != after.Mtim ||
		before.Size != after.Size || before.Mode != after.Mode || before.Uid != after.Uid {
		return nil, ErrFile
	}
	return data, nil
}

// PublishRootPublicGeneration durably publishes a complete immutable handoff.
// Only root can supply it, and readers verify every component independently.
func PublishRootPublicGeneration(target string, data []byte) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" || len(data) == 0 || len(data) > 16384 {
		return ErrFile
	}
	root, err := unix.Open("/", publicRecordDirFlags, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	parts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	return publishPublicGenerationAt(root, parts, 0, data)
}

func publishPublicGenerationAt(root int, parts []string, owner uint32, data []byte) error {
	if len(parts) == 0 || len(parts) > 32 || !isPublicRecordDir(root, owner) {
		return ErrFile
	}
	dir := root
	defer func() {
		if dir != root {
			unix.Close(dir)
		}
	}()
	for i, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\x00") {
			return ErrFile
		}
		if i == len(parts)-1 {
			break
		}
		next, err := unix.Openat(dir, part, publicRecordDirFlags, 0)
		if err != nil {
			return err
		}
		if !isPublicRecordDir(next, owner) {
			unix.Close(next)
			return ErrFile
		}
		if dir != root {
			unix.Close(dir)
		}
		dir = next
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	tmp := ".generation-" + hex.EncodeToString(id[:])
	fd, err := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_RDWR, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	defer unix.Unlinkat(dir, tmp, 0)
	if n, err := f.Write(data); err != nil || n != len(data) {
		return ErrFile
	}
	if f.Chmod(0444) != nil || f.Sync() != nil {
		return ErrFile
	}
	if err := unix.Renameat2(dir, tmp, dir, parts[len(parts)-1], unix.RENAME_NOREPLACE); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	b, err := readPublicRecordAtLimit(root, parts, owner, 16384)
	if err != nil || !bytes.Equal(b, data) {
		return ErrFile
	}
	return nil
}
