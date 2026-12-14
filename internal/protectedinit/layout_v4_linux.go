//go:build linux

package protectedinit

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"golang.org/x/sys/unix"
)

const v4RunnerPayloadBytes = 768 << 20

// Never let bootstrap specify a path to read. This image asset is separately
// bounded and pinned by the compact descriptor delivered by the owner.
func loadRunnerLayoutV4(descriptor *protectedboot.ImageLayout) (*protectedboot.RunnerLayoutV4, error) {
	f, err := openV4ImageAsset(protectedboot.RunnerLayoutV4Path)
	if err != nil {
		return nil, ErrRefused
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil ||
		st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFREG|0444 || st.Nlink != 1 ||
		st.Size <= 0 || st.Size > protectedboot.LayoutV4MaxBytes {
		return nil, ErrRefused
	}
	raw, err := io.ReadAll(io.LimitReader(f, protectedboot.LayoutV4MaxBytes+1))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, ErrRefused
	}
	inv, err := protectedboot.DecodeRunnerLayoutV4(raw, descriptor.SHA256)
	if err != nil || inv.Files["bin/Runner.Listener"] != descriptor.ListenerSHA256 {
		return nil, ErrRefused
	}
	return &inv, nil
}

// openV4ImageAsset refuses submounts and symlinks at every component, not
// just the last path component. Only the compiled-in image asset uses it.
func openV4ImageAsset(filename string) (*os.File, error) {
	if filename != protectedboot.RunnerLayoutV4Path {
		return nil, ErrRefused
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, ErrRefused
	}
	parts := strings.Split(strings.TrimPrefix(filename, "/"), "/")
	for _, part := range parts[:len(parts)-1] {
		next, err := openV4Directory(int(current.Fd()), part, true)
		current.Close()
		if err != nil {
			return nil, err
		}
		current = next
	}
	defer current.Close()
	return openV4Regular(current, parts[len(parts)-1])
}

const v4Resolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

// Prove regular inode type while holding O_PATH before opening for contents.
// In particular, do not open a FIFO or device on rejected input.
func openV4Regular(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: v4Resolve,
	})
	if err != nil {
		return nil, ErrRefused
	}
	defer unix.Close(fd)
	var before, after unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrRefused
	}
	f, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, ErrRefused
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || before.Dev != after.Dev || before.Ino != after.Ino {
		f.Close()
		return nil, ErrRefused
	}
	return f, nil
}

func openV4Directory(parent int, name string, noXdev bool) (*os.File, error) {
	flags := uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	if noXdev {
		flags |= unix.RESOLVE_NO_XDEV
	}
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY, Resolve: flags})
	if err != nil {
		return nil, ErrRefused
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Gid != 0 ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07022 != 0 {
		f.Close()
		return nil, ErrRefused
	}
	return f, nil
}

// verifyV4Bundle walks separately held bin and externals directory descriptors.
// Every child open rejects symlink ancestors, magic links and mount crossings.
// The six eligible links are inspected by descriptor and never followed here;
// their exact, separately pinned executable targets are verified as files.
func verifyV4Bundle(roots [2]*os.File, l *protectedboot.RunnerLayoutV4) error {
	dirs := map[string]bool{"bin": true, "externals": true}
	executable := map[string]bool{"bin/Runner.Listener": true}
	seen := map[string]bool{}
	for file := range l.Files {
		for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
			dirs[dir] = true
		}
	}
	for name, literal := range l.Links {
		target, ok := protectedboot.LayoutV4LinkTarget(name, literal)
		if !ok {
			return ErrRefused
		}
		executable[target] = true
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			dirs[dir] = true
		}
	}
	var total int64
	var walk func(*os.File, string) error
	walk = func(dir *os.File, prefix string) error {
		entries, err := dir.ReadDir(12001)
		if (err != nil && err != io.EOF) || len(entries) > 12000 {
			return ErrRefused
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == "." || name == ".." || name == "" || strings.Contains(name, "/") {
				return ErrRefused
			}
			rel := prefix + "/" + name
			if dirs[rel] {
				sub, err := openV4Directory(int(dir.Fd()), name, true)
				if err != nil {
					return err
				}
				err = walk(sub, rel)
				sub.Close()
				if err != nil {
					return err
				}
				continue
			}
			if seen[rel] {
				return ErrRefused
			}
			pin, isFile := l.Files[rel]
			literal, isLink := l.Links[rel]
			if isFile == isLink {
				return ErrRefused
			}
			if isLink {
				fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{
					Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
					Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
				})
				if err != nil {
					return ErrRefused
				}
				var st unix.Stat_t
				statErr := unix.Fstat(fd, &st)
				var b [256]byte
				n, readErr := unix.Readlinkat(fd, "", b[:])
				unix.Close(fd)
				if statErr != nil || readErr != nil || st.Uid != 0 || st.Gid != 0 ||
					st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Nlink != 1 ||
					n != len(literal) || string(b[:n]) != literal {
					return ErrRefused
				}
			} else {
				f, err := openV4Regular(dir, name)
				if err != nil {
					return ErrRefused
				}
				fd := int(f.Fd())

				var st unix.Stat_t
				err = unix.Fstat(fd, &st)
				capSize, capErr := unix.Fgetxattr(fd, "security.capability", nil)
				if err != nil || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 ||
					(st.Mode != unix.S_IFREG|0444 && st.Mode != unix.S_IFREG|0555) ||
					(executable[rel] && st.Mode != unix.S_IFREG|0555) ||
					st.Size < 0 || st.Size > 512<<20 || capSize > 0 ||
					(capErr != nil && capErr != unix.ENODATA && capErr != unix.ENOTSUP) ||
					st.Size > v4RunnerPayloadBytes-total {
					f.Close()
					return ErrRefused
				}
				total += st.Size
				h := sha256.New()
				n, err := io.Copy(h, io.LimitReader(f, st.Size+1))
				f.Close()
				if err != nil || n != st.Size || hex.EncodeToString(h.Sum(nil)) != pin {
					return ErrRefused
				}
			}
			seen[rel] = true
		}
		return nil
	}
	if err := walk(roots[0], "bin"); err != nil {
		return err
	}
	if err := walk(roots[1], "externals"); err != nil {
		return err
	}
	if len(seen) != len(l.Files)+len(l.Links) {
		return ErrRefused
	}
	return nil
}
