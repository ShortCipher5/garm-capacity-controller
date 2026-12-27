// Package jobcounters reads limited raw observations for a separately
// authenticated provider. An observation is NOT a job-usage attachment.
package jobcounters

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var ErrUnverified = errors.New("cgroup counter source unavailable")

const limit = 64 * 1024

// Point contains independent quantities read between Before and After. Nil
// means unavailable; a kernel-reported zero remains zero. Disk counters apply
// only to Device, never to the whole guest or filesystem occupancy.
type Point struct {
	Before, After time.Time

	CgroupDev, CgroupIno uint64

	CPUNanos, MemoryBytes *uint64

	Device string

	DiskReadBytes, DiskWriteBytes *uint64
	// DiskUsedBytes is a point-in-time occupied-byte gauge for the runner's
	// own verified filesystem, attached by the custody owner rather than read
	// from cgroup files. It is never host free space.
	DiskUsedBytes *uint64
}

// DiskCustody binds one exact runner incarnation to its own block device
// ("major:minor") and a local, no-network reader for that runner's occupied
// filesystem bytes. The zero value leaves disk unmeasured.
type DiskCustody struct {
	Device    string
	UsedBytes func() (uint64, bool)
}

func (d DiskCustody) valid() bool {
	return d.Device != "" && validDevice(d.Device) && d.UsedBytes != nil
}

func (d DiskCustody) device() string { return d.Device }

func (d DiskCustody) readUsed() (*uint64, error) {
	if !d.valid() {
		return nil, ErrUnverified
	}
	used, ok := d.UsedBytes()
	if !ok {
		return nil, ErrUnverified
	}
	return &used, nil
}

// captureDisk reads cgroup counters for the qualified device and attaches the
// runner's own occupied-volume gauge. Without a qualified device it refuses
// any disk reading rather than inventing one.
func captureDisk(ctx context.Context, group *os.File, disk DiskCustody) (Point, error) {
	if disk.Device == "" {
		if disk.UsedBytes != nil {
			return Point{}, ErrUnverified
		}
		return pointCapturer(ctx, group, "")
	}
	if !disk.valid() {
		return Point{}, ErrUnverified
	}
	pt, err := pointCapturer(ctx, group, disk.Device)
	if err != nil {
		return Point{}, err
	}
	if pt.Device != disk.Device {
		return Point{}, ErrUnverified
	}
	used, err := disk.readUsed()
	if err != nil {
		return Point{}, err
	}
	pt.DiskUsedBytes = used
	return pt, nil
}

// Capture reads only fixed accounting files relative to an already-opened,
// non-root cgroup v2 directory. The caller must independently establish its
// origin, exact process epoch, exclusive job window and device topology.
// Never select the directory or device from a job name or untrusted payload.
func Capture(ctx context.Context, group *os.File, device string) (Point, error) {
	if ctx == nil || ctx.Err() != nil || group == nil || device != "" && !validDevice(device) {
		return Point{}, ErrUnverified
	}
	raw, err := group.SyscallConn()
	if err != nil {
		return Point{}, ErrUnverified
	}
	var point Point
	var readErr error
	err = raw.Control(func(fd uintptr) {
		dir := int(fd)
		var fs unix.Statfs_t
		var st, parent unix.Stat_t
		if unix.Fstatfs(dir, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
			unix.Fstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
			unix.Fstatat(dir, "..", &parent, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Dev != parent.Dev || st.Ino == parent.Ino || st.Nlink == 0 {
			readErr = ErrUnverified
			return
		}
		point, readErr = capture(ctx, device, func(name string) (string, error) {
			n, err := unix.Openat2(dir, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
			})
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				return "", nil
			}
			if err != nil {
				return "", ErrUnverified
			}
			file := os.NewFile(uintptr(n), name)
			defer file.Close()
			var actual unix.Stat_t
			if unix.Fstat(n, &actual) != nil || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Dev != st.Dev {
				return "", ErrUnverified
			}
			data, err := io.ReadAll(io.LimitReader(file, limit+1))
			if err != nil || len(data) > limit {
				return "", ErrUnverified
			}
			return string(data), nil
		})
		if readErr == nil {
			var after unix.Stat_t
			if unix.Fstat(dir, &after) != nil || after.Nlink == 0 || after.Dev != st.Dev || after.Ino != st.Ino {
				readErr = ErrUnverified
				return
			}
			point.CgroupDev, point.CgroupIno = uint64(st.Dev), st.Ino
		}
	})
	if err != nil || readErr != nil || ctx.Err() != nil {
		return Point{}, ErrUnverified
	}
	return point, nil
}

// RiskCounters holds cumulative cgroup v2 pressure/stop counters read from
// the same held workload descriptor. Nil means the kernel file or field was
// unavailable; a kernel-reported zero remains a measured zero.
type RiskCounters struct {
	ThrottledNanos *uint64
	OOMKills       *uint64
}

// ReadRisk reads cpu.stat throttling time and memory.events oom_kill from the
// already-opened, non-root cgroup v2 directory. It performs no path lookup.
func ReadRisk(ctx context.Context, group *os.File) (RiskCounters, error) {
	if ctx == nil || ctx.Err() != nil || group == nil {
		return RiskCounters{}, ErrUnverified
	}
	raw, err := group.SyscallConn()
	if err != nil {
		return RiskCounters{}, ErrUnverified
	}
	var out RiskCounters
	var readErr error
	err = raw.Control(func(fd uintptr) {
		dir := int(fd)
		var fs unix.Statfs_t
		var st, parent unix.Stat_t
		if unix.Fstatfs(dir, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
			unix.Fstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
			unix.Fstatat(dir, "..", &parent, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Dev != parent.Dev || st.Ino == parent.Ino || st.Nlink == 0 {
			readErr = ErrUnverified
			return
		}
		read := func(name string) (string, error) {
			n, err := unix.Openat2(dir, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
			})
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				return "", nil
			}
			if err != nil {
				return "", ErrUnverified
			}
			file := os.NewFile(uintptr(n), name)
			defer file.Close()
			var actual unix.Stat_t
			if unix.Fstat(n, &actual) != nil || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Dev != st.Dev {
				return "", ErrUnverified
			}
			data, err := io.ReadAll(io.LimitReader(file, limit+1))
			if err != nil || len(data) > limit {
				return "", ErrUnverified
			}
			return string(data), nil
		}
		out, readErr = parseRiskCounters(ctx, read)
	})
	if err != nil || readErr != nil || ctx.Err() != nil {
		return RiskCounters{}, ErrUnverified
	}
	return out, nil
}

func parseRiskCounters(ctx context.Context, read func(string) (string, error)) (RiskCounters, error) {
	var out RiskCounters
	cpuStat, err := read("cpu.stat")
	if err != nil {
		return RiskCounters{}, ErrUnverified
	}
	for line := range strings.SplitSeq(cpuStat, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "throttled_usec" {
			continue
		}
		if out.ThrottledNanos != nil || len(fields) != 2 {
			return RiskCounters{}, ErrUnverified
		}
		us, err := number(fields[1])
		if err != nil || *us > math.MaxUint64/1000 {
			return RiskCounters{}, ErrUnverified
		}
		*us *= 1000
		out.ThrottledNanos = us
	}
	if ctx.Err() != nil {
		return RiskCounters{}, ErrUnverified
	}
	events, err := read("memory.events")
	if err != nil {
		return RiskCounters{}, ErrUnverified
	}
	for line := range strings.SplitSeq(events, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "oom_kill" {
			continue
		}
		if out.OOMKills != nil || len(fields) != 2 {
			return RiskCounters{}, ErrUnverified
		}
		out.OOMKills, err = number(fields[1])
		if err != nil {
			return RiskCounters{}, ErrUnverified
		}
	}
	return out, nil
}

func number(s string) (*uint64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return nil, ErrUnverified
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return nil, ErrUnverified
	}
	return &n, nil
}

func validDevice(s string) bool {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	x, e := number(a)
	y, f := number(b)
	return e == nil && f == nil && *x <= math.MaxUint32 && *y <= math.MaxUint32
}

func capture(ctx context.Context, device string, read func(string) (string, error)) (Point, error) {
	p := Point{Before: time.Now().UTC(), Device: device}
	names := []string{"cpu.stat", "memory.current"}
	if device != "" {
		names = append(names, "io.stat")
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return Point{}, ErrUnverified
		}
		data, err := read(name)
		if err != nil || len(data) > limit {
			return Point{}, ErrUnverified
		}
		switch name {
		case "cpu.stat":
			for line := range strings.SplitSeq(data, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 || fields[0] != "usage_usec" {
					continue
				}
				if p.CPUNanos != nil || len(fields) != 2 {
					return Point{}, ErrUnverified
				}
				us, err := number(fields[1])
				if err != nil || *us > math.MaxUint64/1000 {
					return Point{}, ErrUnverified
				}
				*us *= 1000
				p.CPUNanos = us
			}
		case "memory.current":
			if data != "" {
				p.MemoryBytes, err = number(strings.TrimSpace(data))
			}
		case "io.stat":
			found := false
			for line := range strings.SplitSeq(data, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 || fields[0] != device {
					continue
				}
				if found {
					return Point{}, ErrUnverified
				}
				found = true
				for _, token := range fields[1:] {
					name, val, ok := strings.Cut(token, "=")
					var dst **uint64
					switch name {
					case "rbytes":
						dst = &p.DiskReadBytes
					case "wbytes":
						dst = &p.DiskWriteBytes
					default:
						continue
					}
					if !ok || *dst != nil {
						return Point{}, ErrUnverified
					}
					*dst, err = number(val)
					if err != nil {
						return Point{}, ErrUnverified
					}
				}
			}
		}
		if err != nil {
			return Point{}, ErrUnverified
		}
	}
	p.After = time.Now().UTC()
	if ctx.Err() != nil || p.After.Before(p.Before) || p.CPUNanos == nil && p.MemoryBytes == nil && p.DiskReadBytes == nil && p.DiskWriteBytes == nil {
		return Point{}, ErrUnverified
	}
	return p, nil
}

// ReadGuestRisk reads throttle counters at the Incus guest limit, one level
// above its delegated payload. A slice's unrelated throttling must never be
// added here. The caller holds the original payload and verifies its quota
// and running identity on both sides of the observation.
func ReadGuestRisk(ctx context.Context, payload *os.File, inode uint64) (RiskCounters, error) {
	if ctx == nil || ctx.Err() != nil || payload == nil || inode == 0 {
		return RiskCounters{}, ErrUnverified
	}
	conn, err := payload.SyscallConn()
	if err != nil {
		return RiskCounters{}, ErrUnverified
	}
	var group *os.File
	err = conn.Control(func(fd uintptr) {
		var fs unix.Statfs_t
		var st, child unix.Stat_t
		if unix.Fstatfs(int(fd), &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
			unix.Fstat(int(fd), &st) != nil || st.Ino != inode || st.Nlink == 0 {
			return
		}
		n, e := unix.Openat(int(fd), "..", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return
		}
		if unix.Fstatat(n, "payload", &child, unix.AT_SYMLINK_NOFOLLOW) != nil || child.Dev != st.Dev || child.Ino != st.Ino {
			unix.Close(n)
			return
		}
		group = os.NewFile(uintptr(n), "incus-guest-limit")
	})
	if group == nil {
		return RiskCounters{}, ErrUnverified
	}
	defer group.Close()
	if err != nil {
		return RiskCounters{}, ErrUnverified
	}
	return ReadRisk(ctx, group)
}
