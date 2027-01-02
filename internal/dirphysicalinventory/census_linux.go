//go:build linux

// Package dirphysicalinventory observes a dedicated host's complete audited
// process set, physical generation journals, block backing and native state.
package dirphysicalinventory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"golang.org/x/sys/unix"
)

var held = dirinventory.ErrIncomplete

type ProcessPolicy struct {
	Cgroup     string `json:"cgroup"`
	Executable string `json:"executable"`
	SHA256     string `json:"sha256"`
}

// The installed list is an exact review of non-runner services, never a glob.
// The PID, cgroup, executable identity and native/KVM scope are observed on
// both sides of every sample. No arbitrary host process counts as idle.
type process struct {
	pid                      int
	uid                      uint32
	cgroup, exe, ns, startID string
}

func bounded(path string, max int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, held
	}
	return b, nil
}
func items(path string, max int) ([]os.DirEntry, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	entries, e := f.ReadDir(max + 1)
	if e != nil && !errors.Is(e, io.EOF) || len(entries) > max {
		return nil, held
	}
	return entries, nil
}
func inGroup(group, parent string) bool {
	return group == parent || strings.HasPrefix(group, parent+"/")
}
func fieldLine(b []byte, key string) string {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, key+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+":"))
		}
	}
	return ""
}
func hostProcesses(ctx context.Context, slices []string, rules []ProcessPolicy) (map[int]process, error) {
	allowed, e := serviceSet(rules)
	if e != nil {
		return nil, e
	}
	return scanHostProcesses(ctx, slices, allowed, nil)
}

func hostProcessesRecovery(ctx context.Context, lanes []string, rules []ProcessPolicy, g dirroster.Graph) (map[int]process, *recoveryScan, error) {
	allowed, e := serviceSet(rules)
	if e != nil || g.Validate() != nil {
		return nil, nil, held
	}
	// Replace only the reviewed original inventory unit's process; fresh
	// dedicated reader and applier units may not shadow existing services.
	var collectorEntries int
	for _, r := range rules {
		if r.Cgroup == g.Reader.Cgroup || r.Cgroup == g.Applier.Cgroup {
			return nil, nil, held
		}
		if r.Cgroup == g.Collector.Cgroup {
			if filepath.Base(r.Executable) != "capacity-dir-lane-birth" {
				return nil, nil, held
			}
			collectorEntries++
		}
	}
	if collectorEntries != 1 {
		return nil, nil, held
	}
	for attempt := 0; attempt < 3; attempt++ {
		rec := newRecoveryScan(g)
		out, err := scanOriginalProcesses(ctx, lanes, allowed, nil, rec)
		if errors.Is(err, errProcessSetChanged) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if e = rec.finish(); e != nil {
			return nil, nil, e
		}
		return out, rec, nil
	}
	return nil, nil, held
}

// DiscoverServices emits a candidate for independent operator review. It
// never writes or activates policy. Run inside the installed inventory unit's
// own systemd cgroup, on the clean original host before physical birth.
func DiscoverServices(ctx context.Context) ([]ProcessPolicy, error) {
	seen := map[[2]string]string{}
	if _, e := scanHostProcesses(ctx, nil, nil, seen); e != nil {
		return nil, e
	}
	result := make([]ProcessPolicy, 0, len(seen))
	for k, h := range seen {
		result = append(result, ProcessPolicy{Cgroup: k[0], Executable: k[1], SHA256: h})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Cgroup == result[j].Cgroup {
			return result[i].Executable < result[j].Executable
		}
		return result[i].Cgroup < result[j].Cgroup
	})
	return result, CheckServices(result)
}
func scanHostProcesses(ctx context.Context, slices []string, allowed, candidate map[[2]string]string) (map[int]process, error) {

	for attempt := 0; attempt < 3; attempt++ {
		sampled := maps.Clone(candidate)
		out, err := scanOriginalProcesses(ctx, slices, allowed, sampled, nil)
		if errors.Is(err, errProcessSetChanged) {
			continue
		}
		if err == nil && candidate != nil {
			maps.Copy(candidate, sampled)
		}
		return out, err
	}
	return nil, held
}

var errProcessSetChanged = errors.New("process set changed during inventory")

func sameInspectedPID(seen, current os.FileInfo) bool {
	return seen != nil && current != nil && os.SameFile(seen, current)
}

// The proc directory and pidfd together bind the pathname reads and the
// positive exit check to the same kernel task. Only that task's exit can
// excuse an incomplete read. A permission error on a live task holds.
func inspectOriginalPID(id int, inspect func(string) error) (os.FileInfo, error) {
	path := filepath.Join("/proc", strconv.Itoa(id))
	dir, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(id, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	current, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !sameInspectedPID(info, current) {
		return nil, errProcessSetChanged
	}
	err = inspect(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()))
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	_, pollErr := unix.Poll(fds, 0)
	if pollErr != nil {
		return nil, pollErr
	}
	if fds[0].Revents&unix.POLLIN != 0 {
		return info, nil
	}
	if fds[0].Revents != 0 {
		return nil, held
	}
	return info, err
}

func scanOriginalProcesses(ctx context.Context, slices []string, allowed, candidate map[[2]string]string, rec *recoveryScan) (map[int]process, error) {
	entries, e := items("/proc", 32768)
	if e != nil {
		return nil, e
	}
	pidns, e := os.Readlink("/proc/1/ns/pid")
	if e != nil {
		return nil, e
	}
	out := map[int]process{}
	inspected := map[int]os.FileInfo{}
	cached := map[[2]uint64]string{}
	for _, d := range entries {
		id, e := strconv.Atoi(d.Name())
		if e != nil || id <= 0 {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A dirfd pins the kernel proc inode even if its numeric PID is reused.
		info, err := inspectOriginalPID(id, func(base string) error {
			return inspectProcess(base, id, slices, allowed, candidate, cached, out, rec)
		})
		if err != nil {
			return nil, err
		}
		if info != nil {
			inspected[id] = info
		}
	}
	// Detect new and replacement PIDs after the walk. A disappearing entry
	// cannot excuse a live, uninspected replacement at the closing sample.
	current, e := items("/proc", 32768)
	if e != nil {
		return nil, e
	}
	for _, d := range current {
		id, err := strconv.Atoi(d.Name())
		if err != nil || id <= 0 {
			continue
		}
		fi, err := os.Stat(filepath.Join("/proc", d.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !sameInspectedPID(inspected[id], fi) {
			return nil, errProcessSetChanged
		}
	}
	self, e := os.Readlink("/proc/self/ns/pid")
	initMount, e1 := os.Readlink("/proc/1/ns/mnt")
	selfMount, e2 := os.Readlink("/proc/self/ns/mnt")
	if e != nil || self != pidns || e1 != nil || e2 != nil || initMount != selfMount {
		return nil, held
	}
	return out, nil
}

func inspectProcess(base string, id int, slices []string, allowed, candidate map[[2]string]string, cached map[[2]uint64]string, out map[int]process, rec *recoveryScan) error {
	status, e := bounded(base+"/status", 1<<16)
	if e != nil {
		return e
	}
	if fieldLine(status, "Kthread") == "1" {
		return nil
	}
	if fieldLine(status, "Kthread") != "0" {
		return held
	}
	cg, e := bounded(base+"/cgroup", 4096)
	if e != nil {
		return e
	}
	s := strings.TrimSuffix(string(cg), "\n")
	if !strings.HasPrefix(s, "0::/") || strings.Count(s, "\n") != 0 {
		return held
	}
	group := strings.TrimPrefix(s, "0::")
	if filepath.Clean(group) != group {
		return held
	}
	ns, e := os.Readlink(base + "/ns/pid")
	if e != nil {
		return e
	}
	path, e := os.Readlink(base + "/exe")
	if e != nil {
		return e
	}
	stat, e := bounded(base+"/stat", 8192)
	if e != nil {
		return e
	}
	idx := bytes.LastIndexByte(stat, ')')
	if idx < 1 {
		return held
	}
	fields := strings.Fields(string(stat[idx+1:]))
	if len(fields) < 20 {
		return held
	}
	uids := strings.Fields(fieldLine(status, "Uid"))
	if len(uids) != 4 {
		return held
	}
	uid, e := strconv.ParseUint(uids[1], 10, 32)
	if e != nil {
		return held
	}

	managed := false
	for _, slice := range slices {
		if inGroup(group, slice) {
			managed = true
			break
		}
	}
	if e := noVirtualMachineFD(base + "/fd"); e != nil {
		return e
	}
	var recoveredRole dirroster.Role
	var recoveredSHA string
	var reserved bool
	if rec != nil {
		recoveredRole, recoveredSHA, reserved = rec.graph.Classify(group, path)
		if reserved && (managed || recoveredRole == "") {
			return held
		}
	}
	if managed {
		out[id] = process{id, uint32(uid), group, path, ns, fields[19]}
		return nil
	}
	// The host's initial PID namespace and any site-enrolled isolated
	// service use the same positive executable+unit binding. General
	// container/VM managers cannot be allowlisted as outside services.
	exe := strings.ToLower(filepath.Base(path))
	if strings.Contains(exe, "incusd") || strings.Contains(exe, "qemu") || strings.HasPrefix(exe, "lxc-") || strings.Contains(exe, "libvirt") || strings.Contains(exe, "firecracker") || strings.Contains(exe, "cloud-hypervisor") {
		return held
	}
	k := [2]string{group, path}
	want, ok := allowed[k]
	if reserved {
		want, ok = recoveredSHA, true
	}
	if candidate == nil && !ok {
		return fmt.Errorf("%w: unreviewed service %s executable %s", held, group, path)
	}
	fd, e := os.Open(base + "/exe")
	if e != nil {
		return e
	}
	fi, e := fd.Stat()
	if e != nil {
		fd.Close()
		return e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Size() <= 0 || fi.Size() > 256<<20 {
		fd.Close()
		return held
	}
	key := [2]uint64{uint64(st.Dev), st.Ino}
	got, ok := cached[key]
	if !ok {
		h := sha256.New()
		n, e := io.CopyN(h, fd, fi.Size())
		if e != nil || n != fi.Size() {
			fd.Close()
			return held
		}
		got = hex.EncodeToString(h.Sum(nil))
		cached[key] = got
	}
	fd.Close()
	if candidate != nil {
		if old, ok := candidate[k]; ok && old != got {
			return held
		}
		candidate[k] = got
	} else if got != want {
		return held
	}
	if reserved {
		if candidate != nil || rec == nil {
			return held
		}
		return rec.observe(base, id, recoveredRole, got, group, path, ns, fields[19], fields[1], uint32(uid), fi)
	}
	return nil
}

func noVirtualMachineFD(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	list, e := f.ReadDir(65537)
	if e != nil && !errors.Is(e, io.EOF) || len(list) > 65536 {
		return held
	}
	for _, v := range list {
		target, e := os.Readlink(filepath.Join(path, v.Name()))
		if e != nil {
			return e
		}
		if strings.HasPrefix(target, "/dev/kvm") || strings.Contains(target, "kvm-vm") || strings.Contains(target, "kvm-vcpu") {
			return held
		}
	}
	return nil
}

type allocationLoop struct {
	index         uint32
	device, inode uint64
	mount         string
	mapped        bool
}

// Bracket the content checks with complete loop and mount samples. Only
// runner media count toward active, regardless of the host baseline.
func (r Route) verifyStorageCensus(ctx context.Context, active map[string]allocationLoop, backing, mounts map[string]bool) error {
	fixed := r.Onboard.FixedMedia
	if len(fixed) > 0 {
		if err := scanStorage(active, backing, mounts, fixed); err != nil {
			return err
		}
		for _, m := range fixed {
			if err := measureFixed(ctx, m, r.NativeSHA, r.StageSHA, r.LXCVersion); err != nil {
				return err
			}
		}
	}
	return scanStorage(active, backing, mounts, fixed)
}

func scanStorage(active map[string]allocationLoop, backing map[string]bool, mounts map[string]bool, fixed []medium) error {
	files := 0
	// For every commissioned directory, identify every backing file. Device
	// associations and mount IDs are re-probed separately against the original.
	for root := range backing {
		list, e := items(root, 4096)
		if e != nil {
			return e
		}
		for _, item := range list {
			path := filepath.Join(root, item.Name())
			files++
			if _, ok := active[path]; !item.Type().IsRegular() || !ok {
				return held
			}
		}
	}
	if files != len(active) {
		return held
	}
	loops, e := items("/sys/block", 16384)
	if e != nil {
		return e
	}
	seenLoops := map[string]string{}
	for _, l := range loops {
		if !strings.HasPrefix(l.Name(), "loop") {
			continue
		}
		b, e := bounded("/sys/block/"+l.Name()+"/loop/backing_file", 4096)
		if errors.Is(e, os.ErrNotExist) {
			// A missing attribute is only expected on a zero-capacity unbound device.
			size, err := bounded("/sys/block/"+l.Name()+"/size", 64)
			if err != nil || string(size) != "0\n" {
				return held
			}
			continue
		}
		if e != nil {
			return e
		}
		path := strings.TrimSuffix(string(b), "\n")
		if path == "" || seenLoops[path] != "" {
			return held
		}
		seenLoops[path] = l.Name()
	}
	body, e := bounded("/proc/self/mountinfo", 8<<20)
	if e != nil {
		return e
	}
	return matchStorage(active, mounts, fixed, seenLoops, body)
}

func matchStorage(active map[string]allocationLoop, mounts map[string]bool, fixed []medium, seenLoops map[string]string, body []byte) error {
	if len(seenLoops) != len(active)+len(fixed) {
		return held
	}
	devices := map[string]string{}
	for path, a := range active {
		dev := fmt.Sprintf("7:%d", a.index)
		if seenLoops[path] != fmt.Sprintf("loop%d", a.index) || devices[dev] != "" {
			return held
		}
		devices[dev] = a.mount
		if a.mapped {
			devices[dev] = "-"
		}
	}
	for _, m := range fixed {
		dev := fmt.Sprintf("7:%d", m.Loop)
		if seenLoops[m.Backing] != fmt.Sprintf("loop%d", m.Loop) || devices[dev] != "" {
			return held
		}
		devices[dev] = m.Root.Path
		for _, a := range active {
			if a.device == m.Device && a.inode == m.Inode {
				return held
			}
		}
	}
	s := bufio.NewScanner(bytes.NewReader(body))
	s.Buffer(make([]byte, 65536), 1<<20)
	count := map[string]int{}
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 10 {
			return held
		}
		if strings.HasPrefix(f[2], "7:") && devices[f[2]] != f[4] {
			return held
		}
		for _, m := range fixed {
			root := m.Root.Path
			if inGroup(f[4], m.Backing) || f[3] == m.Backing {
				return held
			}
			if inGroup(f[4], root) {
				n := len(f)
				if f[4] != root || f[2] != fmt.Sprintf("7:%d", m.Loop) || f[3] != "/" || f[5] != m.Options || f[n-4] != "-" || f[n-3] != "ext4" || f[n-2] != fmt.Sprintf("/dev/loop%d", m.Loop) || f[n-1] != m.SuperOptions {
					return held
				}
				count[root]++
			}
		}
		for root := range mounts {
			if inGroup(f[4], root) {
				if !mounts[root] || f[4] != root {
					return held
				}
				count[root]++
			}
		}
	}
	if s.Err() != nil {
		return held
	}
	for _, m := range fixed {
		if count[m.Root.Path] != 1 {
			return held
		}
	}
	for root, mounted := range mounts {
		if mounted && count[root] != 1 {
			return held
		}
	}
	return nil
}

func CheckServices(rules []ProcessPolicy) error { _, err := serviceSet(rules); return err }
func serviceSet(rules []ProcessPolicy) (map[[2]string]string, error) {
	if len(rules) == 0 || len(rules) > 1024 {
		return nil, held
	}
	allowed := map[[2]string]string{}
	for _, r := range rules {
		if !filepath.IsAbs(r.Executable) || filepath.Clean(r.Executable) != r.Executable || !filepath.IsAbs(r.Cgroup) || filepath.Clean(r.Cgroup) != r.Cgroup || r.Cgroup == "/" || !validDigest(r.SHA256) {
			return nil, held
		}
		k := [2]string{r.Cgroup, r.Executable}
		if _, dup := allowed[k]; dup {
			return nil, held
		}
		allowed[k] = r.SHA256
	}
	return allowed, nil
}
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
