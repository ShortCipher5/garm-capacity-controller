//go:build linux

package observerpressureowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Installation retains an exclusive lock and one durable collector epoch in
// an independently backed, root-controlled directory. A started epoch without
// a reaped record prevents all subsequent activation.
type Installation struct {
	root       *os.File
	record     installationRecord
	prior      WriterPin
	supervisor Supervisor
	active     *Generation
	collector  bool
}

type WriterPin struct {
	Lineage    string `json:"lineage"`
	ServerLeaf string `json:"server_leaf"`
	Generation uint64 `json:"generation"`
}

func (p WriterPin) valid() bool {
	return p.Generation > 0 && validInstallationDigest(p.Lineage) && validInstallationDigest(p.ServerLeaf)
}

type installationRecord struct {
	Writer   WriterPin `json:"writer"`
	Epoch    uint64    `json:"epoch"`
	Roster   string    `json:"roster_sha256"`
	Envelope string    `json:"envelope_sha256"`
}

const maxInstallationEpoch = 4096
const managedSiteOwnerLock = "managed-owner.lock"
const CollectorUID = 65532

func installationName(epoch uint64, suffix string) string {
	return fmt.Sprintf("%020d.%s.json", epoch, suffix)
}

func validInstallationDigest(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s && s != strings.Repeat("0", 64)
}

// OpenInstallation joins the external epoch pin to the actual protected
// retained directory. A missing, rolled-back or uncertain prior epoch refuses.
func OpenInstallation(path string, dev, ino, epoch uint64, roster, envelope string, writer WriterPin) (*Installation, error) {
	if !validInstallationDigest(roster) || !validInstallationDigest(envelope) || !writer.valid() {
		return nil, ErrLifetime
	}
	i, err := lockSiteEpoch(path, dev, ino, epoch, true)
	if err != nil {
		return nil, err
	}
	i.record.Roster, i.record.Envelope, i.record.Writer = roster, envelope, writer
	return i, nil
}

// SiteDirectoryIdentity lets the managed source and the collector prove
// that their two startup paths use the same retained cutover object.
func SiteDirectoryIdentity(dev, ino uint64) string {
	raw := binary.BigEndian.AppendUint64([]byte("garm/tier3/site-directory/v1\x00"), dev)
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(raw, ino))
	return hex.EncodeToString(sum[:])
}

// LockSiteReplacement authorizes one exclusive startup inspection of a new
// epoch after all earlier children were positively reaped. The caller still
// must establish that the previous admission writer is fenced.
func LockSiteReplacement(path string, dev, ino, epoch uint64) (*Installation, error) {
	return lockSiteEpoch(path, dev, ino, epoch, false)
}

func lockSiteEpoch(path string, dev, ino, epoch uint64, collector bool) (*Installation, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		dev == 0 || ino == 0 || epoch == 0 || epoch > maxInstallationEpoch {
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
	i := &Installation{root: root, record: installationRecord{Epoch: epoch}, collector: collector}
	if i.checkPriorEpochs() != nil {
		return nil, ErrLifetime
	}
	ok = true
	return i, nil
}

func (i *Installation) checkPriorEpochs() error {
	names, err := i.root.Readdirnames(3*maxInstallationEpoch + 2)
	if err != nil && err != io.EOF {
		return ErrLifetime
	}
	records := 0
	currentManaged := false
	for _, name := range names {
		if name == managedSiteOwnerLock {
			var st unix.Stat_t
			if unix.Fstatat(int(i.root.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !validManagedSiteLock(st) {
				return ErrLifetime
			}
			continue
		}
		records++
		if len(name) < 21 {
			return ErrLifetime
		}
		epoch, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil || epoch == 0 || epoch > i.record.Epoch {
			return ErrLifetime
		}
		managed := installationName(epoch, "managed")
		if epoch == i.record.Epoch {
			if !i.collector || name != managed || !i.checkManagedBirth(epoch, managed) {
				return ErrLifetime
			}
			currentManaged = true
			continue
		}
		start := installationName(epoch, "started")
		end := installationName(epoch, "reaped")
		if name != start && name != end && name != managed || !i.checkManagedBirth(epoch, managed) {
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
			!validInstallationDigest(record.Roster) || !validInstallationDigest(record.Envelope) || !record.Writer.valid() {
			return ErrLifetime
		}
		if canonical, err := json.Marshal(record); err != nil || !bytes.Equal(a, canonical) {
			return ErrLifetime
		}
		if epoch+1 == i.record.Epoch {
			i.prior = record.Writer
		}
	}
	expected := 3 * (i.record.Epoch - 1)
	if i.collector {
		expected++
	}
	if uint64(records) != expected || currentManaged != i.collector {
		return ErrLifetime
	}
	return nil
}

func managedBirth(epoch uint64) []byte {
	return []byte(strconv.FormatUint(epoch, 10) + "\n")
}

func (i *Installation) checkManagedBirth(epoch uint64, name string) bool {
	raw, err := i.read(name)
	return err == nil && bytes.Equal(raw, managedBirth(epoch))
}

func validManagedSiteLock(st unix.Stat_t) bool {
	return st.Uid == 0 && st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && st.Size == 0
}

// ClaimManagedOwner durably consumes the managed birth before loading runtime
// credentials and pins the sole responder until its service is closed.
func (i *Installation) ClaimManagedOwner() (*os.File, error) {
	if i.collector {
		return nil, ErrLifetime
	}
	fd, err := unix.Openat(int(i.root.Fd()), managedSiteOwnerLock, unix.O_RDONLY|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrLifetime
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !validManagedSiteLock(st) || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil ||
		i.writeRecord(installationName(i.record.Epoch, "managed"), managedBirth(i.record.Epoch)) != nil {
		unix.Close(fd)
		return nil, ErrLifetime
	}
	return os.NewFile(uintptr(fd), managedSiteOwnerLock), nil
}

// PreviousWriter identifies the exact admission writer that must already
// have been fenced before this replacement can consume new credentials.
func (i *Installation) PreviousWriter() WriterPin { return i.prior }

func (i *Installation) ManagedOwnerPresent() bool {
	fd, err := unix.Openat(int(i.root.Fd()), managedSiteOwnerLock, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && validManagedSiteLock(st) &&
		unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB) == unix.EWOULDBLOCK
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
	if !i.collector || !i.ManagedOwnerPresent() {
		return nil, ErrLifetime
	}
	file, err := sealLaunchInput(input)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := i.write("started"); err != nil {
		return nil, err
	}
	credential := &syscall.Credential{Uid: CollectorUID, Gid: CollectorUID}
	i.active, err = i.supervisor.start("/proc/self/exe", file, credential, args...)
	return i.active, err
}

// RenewProof sends only boot-relative expiry on the existing anonymous pipe;
// the child never receives the canonical writer's credentials.
func (i *Installation) RenewProof(proof ProofWindow) error {
	return i.supervisor.renewProof(i.active, proof)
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
	return i.writeRecord(installationName(i.record.Epoch, suffix), raw)
}

func (i *Installation) writeRecord(name string, raw []byte) error {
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
