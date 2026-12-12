package dircustody

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var errRecordAbsent = errors.New("dir custody journal record absent")

func lockDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrHeld
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrHeld
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = unix.Close(fd)
		return nil, ErrHeld
	}
	return os.NewFile(uintptr(fd), "dir-custody-journal"), nil
}

func (c *Custodian) lock() (*os.File, error) { return lockDirectory(c.directory) }

func Provision(directory string, e Enrollment) error {
	if !e.Allocation.Valid() || !validHash(e.PolicySHA256) || !validHash(e.InitialHead.CheckpointSHA256) ||
		e.InitialHead.Epoch == 0 || !e.validRootRelative() || filepath.Dir(e.Paths.BackingFile) != e.Paths.BackingDirectory {
		return ErrHeld
	}
	dir, err := lockDirectory(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, name := range []string{"enrollment.json", "intent.json", "withdrawn.json", "withdraw-hold.json", "terminal.json"} {
		if _, err := readRecord(dir, name); !errors.Is(err, errRecordAbsent) {
			return ErrHeld
		}
	}
	return writeRecord(dir, "enrollment.json", canonical(e))
}

func readRecord(directory *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, errRecordAbsent
	}
	if err != nil {
		return nil, ErrHeld
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	const limit = 16384
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size <= 0 || st.Size > limit {
		return nil, ErrHeld
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, ErrHeld
	}
	return raw, nil
}

func writeRecord(directory *os.File, name string, raw []byte) error {
	if len(raw) == 0 || len(raw) > 16384 {
		return ErrHeld
	}
	if journalWriteGate != nil {
		if err := journalWriteGate(name); err != nil {
			return err
		}
	}
	dfd, temp := int(directory.Fd()), ".writing-"+rand.Text()
	fd, err := unix.Openat(dfd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrHeld
	}
	defer unix.Unlinkat(dfd, temp, 0)
	f := os.NewFile(uintptr(fd), temp)
	n, err := f.Write(raw)
	if err != nil || n != len(raw) || f.Sync() != nil {
		f.Close()
		return ErrHeld
	}
	if f.Close() != nil || unix.Renameat2(dfd, temp, dfd, name, unix.RENAME_NOREPLACE) != nil || directory.Sync() != nil {
		return ErrHeld
	}
	return nil
}

// journalWriteGate is nil in production. Tests use it to inject durable-journal
// write failures without changing production ownership or modes.
var journalWriteGate func(name string) error

// replaceRecord atomically updates diagnostic status metadata (such as hold.json
// and the classified withdraw hold). Immutable lifecycle records (enrollment.json,
// intent.json, terminal.json) must always use writeRecord with RENAME_NOREPLACE.
func replaceRecord(directory *os.File, name string, raw []byte) error {
	if len(raw) == 0 || len(raw) > 16384 {
		return ErrHeld
	}
	if journalWriteGate != nil {
		if err := journalWriteGate(name); err != nil {
			return err
		}
	}
	dfd, temp := int(directory.Fd()), ".status-"+rand.Text()
	fd, err := unix.Openat(dfd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrHeld
	}
	defer unix.Unlinkat(dfd, temp, 0)
	f := os.NewFile(uintptr(fd), temp)
	n, err := f.Write(raw)
	if err != nil || n != len(raw) || f.Sync() != nil {
		f.Close()
		return ErrHeld
	}
	if f.Close() != nil || unix.Renameat(dfd, temp, dfd, name) != nil || directory.Sync() != nil {
		return ErrHeld
	}
	return nil
}

func (c *Custodian) readTerminal(f *os.File, req RetainedReceiptRequest) (terminalRecord, error) {
	var r terminalRecord
	raw, err := readRecord(f, "terminal.json")
	if err != nil || json.Unmarshal(raw, &r) != nil || !bytes.Equal(raw, canonical(r)) ||
		!req.Original.Valid() || !validHash(req.Challenge) || req.Original != r.Original ||
		req.Original.PreStart.Allocation != c.enrollment.Allocation || req.DeleteClaim != r.DeleteClaim || req.DeleteID != r.DeleteID ||
		r.PathDigest != c.enrollment.Paths.Digest() || !validHash(r.ProcessRecord) || r.CompletedAt.IsZero() {
		return terminalRecord{}, ErrHeld
	}
	intent := terminalRecord{Original: r.Original, DeleteClaim: r.DeleteClaim, DeleteID: r.DeleteID,
		ProcessRecord: r.ProcessRecord, PathDigest: r.PathDigest}
	pending, err := readRecord(f, "intent.json")
	if err != nil || !bytes.Equal(pending, canonical(intent)) || f.Sync() != nil ||
		r.PhysicalHead != c.anchor.PredictSpend(c.spend("withdraw", commitment("garm-dir-storage-intent/v1", intent), c.enrollment.InitialHead)) {
		return terminalRecord{}, ErrHeld
	}
	return r, nil
}
