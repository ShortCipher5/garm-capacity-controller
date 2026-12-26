package runnercpu

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"golang.org/x/sys/unix"
)

const root = "/sys/fs/cgroup/garmrunners.slice"
const state = "/var/lib/garm-runner-cpu"
const report = state + "/readback.json"
const approval = "/etc/garm-capacity/runner-cpu.json"

var service = regexp.MustCompile(`^garm-runner-[a-z0-9][a-z0-9-]{0,80}\.service$`)

type kernel struct {
	Approval
	slice      string
	serviceSet string
}

func (k kernel) open() (*os.File, error) {
	path := root
	if k.slice != "" {
		path = "/sys/fs/cgroup/" + k.slice
	}
	fd, e := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	var fs unix.Statfs_t
	var st unix.Stat_t
	fail := func() (*os.File, error) { f.Close(); return nil, ErrBoundary }
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || st.Ino != k.Boundary {
		return fail()
	}
	procs, e := fileAt(fd, "cgroup.procs")
	if e != nil || procs != "" {
		return fail()
	}
	names, e := f.Readdirnames(1024)
	if e != nil || len(names) >= 1024 {
		return fail()
	}
	found := 0
	actual := map[string]uint64{}
	for _, name := range names {
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return fail()
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if st.Uid != 0 || st.Mode&0022 != 0 {
				return fail()
			}
			if k.slice != "" {
				if found != 0 || !dirScope.MatchString(name) {
					return fail()
				}
			} else {
				if !service.MatchString(name) {
					return fail()
				}
				actual[name] = st.Ino
			}
			found++
		}
	}
	if k.slice == "" {
		expected := k.serviceSet
		if expected == "" {
			expected = serviceDigest(k.Services)
		}
		if found == 0 || found > 256 || serviceDigest(actual) != expected {
			return fail()
		}
	}
	return f, nil
}
func fileAt(fd int, name string) (string, error) {
	n, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return "", ErrBoundary
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(raw) > 4096 {
		return "", ErrBoundary
	}
	return strings.TrimSpace(string(raw)), nil
}
func quota(fd int) (int64, error) {
	value, e := fileAt(fd, "cpu.max")
	fields := strings.Fields(value)
	if e != nil || len(fields) != 2 || fields[1] != "100000" {
		return 0, ErrBoundary
	}
	q, e := strconv.ParseInt(fields[0], 10, 64)
	if e != nil || q < 1000 || q%100 != 0 || q > 409600000 {
		return 0, ErrBoundary
	}
	burst, e := fileAt(fd, "cpu.max.burst")
	if e != nil || burst != "0" {
		return 0, ErrBoundary
	}
	return q / 100, nil
}
func (k kernel) read() (Reading, error) {
	var r Reading
	f, e := k.open()
	if e != nil {
		return r, e
	}
	defer f.Close()
	fd := int(f.Fd())
	if r.Limit, e = quota(fd); e != nil {
		return r, e
	}
	data, e := fileAt(fd, "cpu.stat")
	if e != nil {
		return r, e
	}
	r.Usage, r.Throttled = -1, -1
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, e := strconv.ParseInt(fields[1], 10, 64)
		if e != nil || v < 0 {
			return r, ErrBoundary
		}
		switch fields[0] {
		case "usage_usec":
			r.Usage = v
		case "throttled_usec":
			r.Throttled = v
		}
	}
	if r.Usage < 0 || r.Throttled < 0 {
		return r, ErrBoundary
	}
	return r, nil
}
func (k kernel) write(from, to int64) error {
	if to < k.Floor || to > k.Ceiling {
		return ErrBoundary
	}
	f, e := k.open()
	if e != nil {
		return e
	}
	defer f.Close()
	fd := int(f.Fd())
	current, e := quota(fd)
	if e != nil || current != from {
		return ErrBoundary
	}
	n, e := unix.Openat(fd, "cpu.max", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer unix.Close(n)
	v := []byte(fmt.Sprintf("%d 100000", to*100))
	count, e := unix.Write(n, v)
	if e != nil || count != len(v) {
		return ErrBoundary
	}
	return nil
}
func load(path string, dst any) error {
	fd, e := unix.Open(path, unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > 4<<20 {
		return ErrBoundary
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrBoundary
	}
	return nil
}
func persist(path string, v any, mode os.FileMode) error {
	f, e := os.CreateTemp(state, ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if json.NewEncoder(f).Encode(v) != nil || f.Chmod(mode) != nil || f.Sync() != nil {
		f.Close()
		return ErrBoundary
	}
	if f.Close() != nil || os.Rename(f.Name(), path) != nil {
		return ErrBoundary
	}
	dir, e := os.Open(state)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

// ReadReport independently verifies the effective kernel limit from the
// inventory account. It cannot write cpu.max or authorize a new policy.
func ReadReport(boot string) *pressurepolicy.RuntimeReport {
	var r pressurepolicy.RuntimeReport
	if !trustedDirectory(state) || load(report, &r) != nil || r.Boot != boot || r.At > time.Now().UnixMilli() || time.Now().UnixMilli()-r.At > 90000 {
		return nil
	}
	if len(r.DIR) > 0 {
		if !r.ValidShares() {
			return nil
		}
		for i, p := range r.DIR {
			k := kernel{Approval: Approval{Boundary: p.Inode}, slice: p.Name}
			f, err := k.open()
			if err != nil {
				return nil
			}
			q, err := quota(int(f.Fd()))
			f.Close()
			want := share(r.Applied, len(r.DIR), i)
			if len(r.Shares) > 0 {
				want = r.Shares[i]
			}
			if err != nil || q != want {
				return nil
			}
		}
		return &r
	}
	if len(r.ServiceSet) != 64 {
		return nil
	}
	k := kernel{Approval: Approval{Boundary: r.Boundary}, serviceSet: r.ServiceSet}
	f, err := k.open()
	if err != nil {
		return nil
	}
	defer f.Close()
	if q, e := quota(int(f.Fd())); e != nil || q != r.Applied {
		return nil
	}
	return &r
}
