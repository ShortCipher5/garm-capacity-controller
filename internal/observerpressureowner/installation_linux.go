//go:build linux

package observerpressureowner

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Installation retains an exclusive lock and one durable collector epoch in
// an independently backed, root-controlled directory. A started epoch without
// a reaped record prevents all subsequent activation.
type Installation struct {
	root       *os.File
	record     installationRecord
	supervisor Supervisor
	active     *Generation
}

type installationRecord struct {
	Epoch    uint64 `json:"epoch"`
	Roster   string `json:"roster_sha256"`
	Envelope string `json:"envelope_sha256"`
}

const maxInstallationEpoch = 4096

func installationName(epoch uint64, suffix string) string {
	return fmt.Sprintf("%020d.%s.json", epoch, suffix)
}

func validInstallationDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s && s != strings.Repeat("0", 64)
}

// OpenInstallation joins the external epoch pin to the actual protected
// retained directory. A missing, rolled-back or uncertain prior epoch refuses.
func OpenInstallation(path string, dev, ino, epoch uint64, roster, envelope string) (*Installation, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		dev == 0 || ino == 0 || epoch == 0 || epoch > maxInstallationEpoch ||
		!validInstallationDigest(roster) || !validInstallationDigest(envelope) {
		return nil, ErrLifetime
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrLifetime
	}
	root := os.NewFile(uintptr(fd), "retained-pressure-epochs")
	ok := false
	defer func() {
		if !ok {
			_ = root.Close()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode != unix.S_IFDIR|0700 ||
		st.Dev != dev || st.Ino != ino || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrLifetime
	}
	i := &Installation{root: root, record: installationRecord{epoch, roster, envelope}}
	if i.checkPriorEpochs() != nil {
		return nil, ErrLifetime
	}
	ok = true
	return i, nil
}

func (i *Installation) checkPriorEpochs() error {
	names, err := i.root.Readdirnames(2 * maxInstallationEpoch)
	if err != nil && err != io.EOF || uint64(len(names)) != 2*(i.record.Epoch-1) {
		return ErrLifetime
	}
	for _, name := range names {
		if len(name) < 21 {
			return ErrLifetime
		}
		epoch, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil || epoch == 0 || epoch >= i.record.Epoch {
			return ErrLifetime
		}
		start := installationName(epoch, "started")
		end := installationName(epoch, "reaped")
		if name != start && name != end {
			return ErrLifetime
		}
		a, err := i.read(start)
		if err != nil {
			return err
		}
		b, err := i.read(end)
		if err != nil || !bytes.Equal(a, b) {
			return ErrLifetime
		}
		var record installationRecord
		if json.Unmarshal(a, &record) != nil || record.Epoch != epoch ||
			!validInstallationDigest(record.Roster) || !validInstallationDigest(record.Envelope) {
			return ErrLifetime
		}
		if canonical, err := json.Marshal(record); err != nil || !bytes.Equal(a, canonical) {
			return ErrLifetime
		}
	}
	return nil
}

func (i *Installation) read(name string) ([]byte, error) {
	fd, err := unix.Openat(int(i.root.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrLifetime
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > 512 {
		return nil, ErrLifetime
	}
	raw, err := io.ReadAll(io.LimitReader(file, 513))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, ErrLifetime
	}
	return raw, nil
}

// Start consumes this epoch before opening the collector. An uncertain start
// keeps the durable record, even if the process was never observed.
func (i *Installation) Start(input []byte, args ...string) (*Generation, error) {
	file, err := sealLaunchInput(input)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := i.write("started"); err != nil {
		return nil, err
	}
	i.active, err = i.supervisor.start("/proc/self/exe", file, args...)
	return i.active, err
}

func (i *Installation) Reap(ctx context.Context) error {
	if i.supervisor.Revoke(ctx, i.active) != nil {
		return ErrLifetime
	}
	return i.write("reaped")
}

func (i *Installation) write(suffix string) error {
	raw, err := json.Marshal(i.record)
	if err != nil {
		return ErrLifetime
	}
	name := installationName(i.record.Epoch, suffix)
	fd, err := unix.Openat(int(i.root.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrLifetime
	}
	file := os.NewFile(uintptr(fd), name)
	n, writeErr := file.Write(raw)
	syncErr, closeErr := file.Sync(), file.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil || i.root.Sync() != nil {
		return ErrLifetime
	}
	return nil
}

func (i *Installation) Close() error {
	return i.root.Close()
}
