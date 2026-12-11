//go:build linux

package nativedevice

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// DirDaemonPinSpec identifies a pinned, deny-default cgroup v2 BPF device
// filter attached to a private guarded-dir Incus daemon cgroup. The program
// permits only the minimal safe character devices in commonDevices() and
// denies all block devices (including major 7 /dev/loop*) and /dev/loop-control
// (char 10:237). It never authorizes storage retirement by itself.
type DirDaemonPinSpec struct {
	BirthID       string `json:"birth_id"`
	CgroupPath    string `json:"cgroup_path"`
	CgroupInode   uint64 `json:"cgroup_inode"`
	PinPath       string `json:"pin_path"`
	ProgramID     uint32 `json:"program_id"`
	LinkID        uint32 `json:"link_id"`
	ProgramSHA256 string `json:"program_sha256"`
}

// DirDaemonProgram returns the deterministic deny-default BPF_PROG_TYPE_CGROUP_DEVICE
// bytecode for a guarded-dir private Incus daemon and its guest containers.
// It allows no block devices (all major 7 loop devices denied) and no
// /dev/loop-control (char 10:237 denied).
func DirDaemonProgram() []byte {
	return deviceProgram(commonDevices())
}

// DirDaemonProgramSHA256 returns the lowercase hex SHA-256 digest of DirDaemonProgram().
func DirDaemonProgramSHA256() string {
	return digest(DirDaemonProgram())
}

// Valid checks the structural invariants of a DirDaemonPinSpec without reading kernel state.
func (s DirDaemonPinSpec) Valid() bool {
	if len(s.BirthID) != 64 {
		return false
	}
	raw, err := hex.DecodeString(s.BirthID)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != s.BirthID {
		return false
	}
	if !filepath.IsAbs(s.CgroupPath) || filepath.Clean(s.CgroupPath) != s.CgroupPath ||
		!strings.HasPrefix(s.CgroupPath, "/sys/fs/cgroup/") ||
		!filepath.IsAbs(s.PinPath) || filepath.Clean(s.PinPath) != s.PinPath ||
		!strings.HasPrefix(s.PinPath, "/sys/fs/bpf/") {
		return false
	}
	return s.CgroupInode != 0 && s.ProgramID != 0 && s.LinkID != 0 &&
		s.ProgramSHA256 == DirDaemonProgramSHA256()
}

// InstallDirDaemonFilter loads, attaches, and pins the deny-all-block /
// no-loop-control BPF cgroup device filter on an empty root-owned cgroup v2
// directory before the private dir Incus daemon starts.
func InstallDirDaemonFilter(ctx context.Context, birthID, cgroupPath, registry, pinRoot string) (DirDaemonPinSpec, error) {
	var zero DirDaemonPinSpec
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 ||
		len(birthID) != 64 || !strings.HasPrefix(cgroupPath, "/sys/fs/cgroup/") ||
		secure(cgroupPath) != nil || secure(registry) != nil || secure(pinRoot) != nil {
		return zero, ErrDevice
	}
	if _, err := hex.DecodeString(birthID); err != nil || strings.ToLower(birthID) != birthID {
		return zero, ErrDevice
	}
	if _, err := hostPinMount(pinRoot); err != nil {
		return zero, ErrDevice
	}
	var bpffs unix.Statfs_t
	if unix.Statfs(pinRoot, &bpffs) != nil || bpffs.Type != unix.BPF_FS_MAGIC {
		return zero, ErrDevice
	}
	cg, err := os.Open(cgroupPath)
	if err != nil {
		return zero, ErrDevice
	}
	defer cg.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(cg.Fd()), &st) != nil || st.Ino == 0 ||
		unix.Fstatfs(int(cg.Fd()), &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return zero, ErrDevice
	}
	procs, err := os.ReadFile(filepath.Join(cgroupPath, "cgroup.procs"))
	if err != nil || len(strings.TrimSpace(string(procs))) != 0 {
		return zero, ErrDevice
	}
	entries, err := os.ReadDir(cgroupPath)
	if err != nil {
		return zero, ErrDevice
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return zero, ErrDevice
		}
	}
	raw := DirDaemonProgram()
	spec := DirDaemonPinSpec{
		BirthID:       birthID,
		CgroupPath:    cgroupPath,
		CgroupInode:   st.Ino,
		PinPath:       filepath.Join(pinRoot, "dir-daemon-devices-"+birthID),
		ProgramSHA256: digest(raw),
	}
	dir := filepath.Join(registry, birthID)
	if os.Mkdir(dir, 0700) != nil || syncDir(registry) != nil {
		return zero, ErrDevice
	}
	intent, _ := json.Marshal(spec)
	if writeNew(filepath.Join(dir, "dir-devices-intent.json"), intent) != nil {
		return zero, ErrDevice
	}
	prog, err := load(raw)
	if err != nil {
		return zero, ErrDevice
	}
	defer unix.Close(prog)
	pi, err := info(prog, 16)
	if err != nil || binary.LittleEndian.Uint32(pi) != unix.BPF_PROG_TYPE_CGROUP_DEVICE {
		return zero, ErrDevice
	}
	spec.ProgramID = binary.LittleEndian.Uint32(pi[4:])
	if spec.ProgramID == 0 {
		return zero, ErrDevice
	}
	lf, err := link(prog, int(cg.Fd()))
	if err != nil {
		return zero, ErrDevice
	}
	defer unix.Close(lf)
	li, err := info(lf, 32)
	if err != nil {
		return zero, ErrDevice
	}
	spec.LinkID = binary.LittleEndian.Uint32(li[4:])
	if spec.LinkID == 0 || !matchesLink(li, spec.ProgramID, spec.LinkID, spec.CgroupInode) {
		return zero, ErrDevice
	}
	if pin(lf, spec.PinPath) != nil || os.Chmod(spec.PinPath, 0600) != nil {
		return zero, ErrDevice
	}
	if err := VerifyDirDaemonFilter(ctx, spec); err != nil {
		return zero, ErrDevice
	}
	complete, _ := json.Marshal(spec)
	if writeNew(filepath.Join(dir, "dir-devices-complete.json"), complete) != nil {
		return zero, ErrDevice
	}
	return spec, nil
}

// VerifyDirDaemonFilter measures the live kernel state of a pinned dir daemon
// cgroup device filter. It checks that the bpffs mount is host-retained, the
// cgroup inode matches, the pinned BPF link matches the expected program and
// cgroup IDs, and the program is currently effective on the cgroup.
func VerifyDirDaemonFilter(ctx context.Context, spec DirDaemonPinSpec) error {
	if ctx == nil || ctx.Err() != nil || !spec.Valid() {
		return ErrDevice
	}
	pinDir := filepath.Dir(spec.PinPath)
	if secure(pinDir) != nil || secure(spec.CgroupPath) != nil {
		return ErrDevice
	}
	if _, err := hostPinMount(pinDir); err != nil {
		return ErrDevice
	}
	var bpffs unix.Statfs_t
	if unix.Statfs(pinDir, &bpffs) != nil || bpffs.Type != unix.BPF_FS_MAGIC {
		return ErrDevice
	}
	cg, err := os.Open(spec.CgroupPath)
	if err != nil {
		return ErrDevice
	}
	defer cg.Close()
	var st unix.Stat_t
	var cgfs unix.Statfs_t
	if unix.Fstat(int(cg.Fd()), &st) != nil || st.Ino != spec.CgroupInode ||
		unix.Fstatfs(int(cg.Fd()), &cgfs) != nil || cgfs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrDevice
	}
	fd, err := get(spec.PinPath)
	if err != nil {
		return ErrDevice
	}
	defer unix.Close(fd)
	li, err := info(fd, 32)
	if err != nil || !matchesLink(li, spec.ProgramID, spec.LinkID, spec.CgroupInode) ||
		!effective(int(cg.Fd()), spec.ProgramID) {
		return ErrDevice
	}
	return ctx.Err()
}

// RetireDirDaemonFilter removes only the captured link of a verified retired
// generation in an empty service cgroup. Keep an immutable intent across a
// dropped acknowledgement so a foreign or reused bpffs object is never removed.
func RetireDirDaemonFilter(ctx context.Context, pin DirDaemonPinSpec, registry string) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !pin.Valid() || secure(registry) != nil {
		return ErrDevice
	}
	root := filepath.Join(registry, pin.BirthID)
	if secure(root) != nil {
		return ErrDevice
	}
	want, err := json.Marshal(pin)
	if err != nil {
		return ErrDevice
	}
	original, err := securefiles.Read(filepath.Join(root, "dir-devices-complete.json"), 16384)
	if err != nil || !bytes.Equal(original, want) {
		return ErrDevice
	}
	intent := filepath.Join(root, "dir-devices-retire.json")
	existing, err := securefiles.Read(intent, 16384)
	if err != nil {
		if _, err := os.Lstat(intent); !errors.Is(err, os.ErrNotExist) {
			return ErrDevice
		}
		if VerifyDirDaemonFilter(ctx, pin) != nil || writeNew(intent, want) != nil {
			return ErrDevice
		}
	} else if !bytes.Equal(existing, want) {
		return ErrDevice
	}
	if _, err := os.Lstat(pin.PinPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	procs, err := os.ReadFile(filepath.Join(pin.CgroupPath, "cgroup.procs"))
	if err != nil || len(bytes.TrimSpace(procs)) > 0 {
		return ErrDevice
	}
	entries, err := os.ReadDir(pin.CgroupPath)
	if err != nil {
		return ErrDevice
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return ErrDevice
		}
	}
	if VerifyDirDaemonFilter(ctx, pin) != nil || os.Remove(pin.PinPath) != nil {
		return ErrDevice
	}
	return nil
}
