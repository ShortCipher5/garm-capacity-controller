//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const localTier2CollectorPath = "usr/local/libexec/capacity-host-inventory"
const maxLocalTier2CollectorBytes = 64 << 20
const localTier2BootPath = "/proc/sys/kernel/random/boot_id"

var errTier2MonitorObservation = errors.New("local monitor inventory unavailable")
var localTier2BootID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

type localTier2MonitorSource struct {
	root     int
	owner    uint32
	readBoot func() (string, error)
	clock    func() time.Time
}

// NewLocalTier2PressureCollectorObserver enables exactly one explicitly
// commissioned localhost inventory target for the existing monitor review.
// The selected target must be independently bound to this worker's physical
// machine, current boot and reviewed artifact via protected configuration. This
// cannot observe an arbitrary Add Server target, SSH endpoint or a sibling
// namespace. Do not run it from the gateway for a remote target. Its result
// does not authorize writes or attest that collector policy is active.
func NewLocalTier2PressureCollectorObserver(expected Tier2MonitorTarget) (func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error), error) {
	if !validLocalTier2MonitorTarget(expected) {
		return nil, errTier2MonitorObservation
	}
	return func(ctx context.Context, target Tier2MonitorTarget) (Tier2MonitorInventory, error) {
		if ctx == nil || ctx.Err() != nil || target != expected {
			return Tier2MonitorInventory{}, errTier2MonitorObservation
		}
		root, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return Tier2MonitorInventory{}, errTier2MonitorObservation
		}
		defer unix.Close(root)
		probe := localTier2MonitorSource{root: root, owner: 0, readBoot: readLocalTier2Boot, clock: time.Now}
		return probe.inspect(ctx, target)
	}, nil
}

func validLocalTier2MonitorTarget(t Tier2MonitorTarget) bool {
	return t.HostID != "" && t.Collector == Tier2PressureCollector && t.Activation == Tier2MonitorFixedSSH &&
		bridgeCanonicalSHA256(t.MachineIDSHA256) && bridgeCanonicalSHA256(t.ArtifactSHA256) &&
		localTier2BootID.MatchString(t.BootID) && t.BootID != "00000000-0000-0000-0000-000000000000"
}

func (s localTier2MonitorSource) inspect(ctx context.Context, target Tier2MonitorTarget) (Tier2MonitorInventory, error) {
	no := Tier2MonitorInventory{}
	if ctx == nil || ctx.Err() != nil || !validLocalTier2MonitorTarget(target) {
		return no, errTier2MonitorObservation
	}
	boot, err := s.readBoot()
	if err != nil || boot != target.BootID {
		return no, errTier2MonitorObservation
	}
	machine, err := s.digest(ctx, "etc/machine-id", 128, false)
	if err != nil || machine != target.MachineIDSHA256 {
		return no, errTier2MonitorObservation
	}
	artifact, err := s.digest(ctx, localTier2CollectorPath, maxLocalTier2CollectorBytes, true)
	if err != nil {
		// A single packaged location missing does not rule out manual,
		// alternate or external agents; never turn ENOENT into install advice.
		return no, errTier2MonitorObservation
	}
	nextMachine, err := s.digest(ctx, "etc/machine-id", 128, false)
	if err != nil || nextMachine != machine {
		return no, errTier2MonitorObservation
	}
	nextBoot, err := s.readBoot()
	if err != nil || nextBoot != boot || ctx.Err() != nil {
		return no, errTier2MonitorObservation
	}
	return Tier2MonitorInventory{
		HostID: target.HostID, MachineIDSHA256: machine, BootID: boot,
		Collector: target.Collector, ArtifactSHA256: artifact, Activation: target.Activation,
		Installed: true, ObservedAt: s.clock(),
		// File presence alone proves neither installed SSH wiring nor running
		// health; an independently reviewed current Tier 3 source must say.
		Complete: false, ActivationKnown: false, Active: false,
	}, nil
}

func readLocalTier2Boot() (string, error) {
	f, err := os.OpenFile(localTier2BootPath, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", errTier2MonitorObservation
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", errTier2MonitorObservation
	}
	b, err := io.ReadAll(io.LimitReader(f, 64))
	boot := strings.TrimSuffix(string(b), "\n")
	if err != nil || !localTier2BootID.MatchString(boot) {
		return "", errTier2MonitorObservation
	}
	return boot, nil
}

func localTier2Protected(st unix.Stat_t, owner uint32, kind uint32) bool {
	return st.Uid == owner && st.Mode&unix.S_IFMT == kind && st.Mode&0022 == 0
}

func (s localTier2MonitorSource) digest(ctx context.Context, path string, limit int64, executable bool) (string, error) {
	components := strings.Split(path, "/")
	dirs := []int{s.root}
	defer func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
	}()
	var rootStat unix.Stat_t
	if unix.Fstat(s.root, &rootStat) != nil || !localTier2Protected(rootStat, s.owner, unix.S_IFDIR) {
		return "", errTier2MonitorObservation
	}
	for _, part := range components[:len(components)-1] {
		next, err := unix.Openat(dirs[len(dirs)-1], part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", errTier2MonitorObservation
		}
		dirs = append(dirs, next)
		var stat unix.Stat_t
		if unix.Fstat(next, &stat) != nil || !localTier2Protected(stat, s.owner, unix.S_IFDIR) {
			return "", errTier2MonitorObservation
		}
	}
	dir := dirs[len(dirs)-1]
	leaf := components[len(components)-1]
	// Inspect without opening an arbitrary device/FIFO. Only a previously
	// pinned, validated inode is reopened read-only through our own procfd.
	fd, err := unix.Openat(dir, leaf, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", errTier2MonitorObservation
	}
	defer unix.Close(fd)
	var initial unix.Stat_t
	if unix.Fstat(fd, &initial) != nil || !localTier2Protected(initial, s.owner, unix.S_IFREG) ||
		initial.Nlink != 1 || initial.Size <= 0 || initial.Size > limit ||
		(executable && (initial.Mode&0111 != 0111 || initial.Mode&07000 != 0)) {
		return "", errTier2MonitorObservation
	}
	f, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", errTier2MonitorObservation
	}
	defer f.Close()
	var actual unix.Stat_t
	if unix.Fstat(int(f.Fd()), &actual) != nil || !localTier2ArtifactSame(initial, actual) {
		return "", errTier2MonitorObservation
	}
	h := sha256.New()
	scratch := make([]byte, 32<<10)
	r := io.LimitReader(f, limit+1)
	var n int64
	for ctx.Err() == nil {
		k, err := r.Read(scratch)
		n += int64(k)
		_, _ = h.Write(scratch[:k])
		if err == io.EOF {
			break
		}
		if err != nil || n > limit {
			return "", errTier2MonitorObservation
		}
	}
	var current unix.Stat_t
	if n != initial.Size || ctx.Err() != nil || unix.Fstat(int(f.Fd()), &actual) != nil || !localTier2ArtifactSame(initial, actual) ||
		unix.Fstatat(dir, leaf, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !localTier2ArtifactSame(initial, current) {
		return "", errTier2MonitorObservation
	}
	// Ensure the held directories still form the original anchored path.
	// A moved directory can otherwise retain a valid leaf under an old fd.
	for index, held := range dirs[1:] {
		var named, pinned unix.Stat_t
		if unix.Fstat(held, &pinned) != nil ||
			unix.Fstatat(dirs[index], components[index], &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			!localTier2Protected(named, s.owner, unix.S_IFDIR) ||
			pinned.Dev != named.Dev || pinned.Ino != named.Ino {
			return "", errTier2MonitorObservation
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func localTier2ArtifactSame(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink &&
		a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
