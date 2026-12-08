package hostinventory

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"golang.org/x/sys/unix"
)

const heldPressureMountMask = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE

// PressureProcMount identifies one Linux procfs mount root observed via its
// held descriptor. The unique mount ID is local to the running kernel; the
// tuple is never an enrolled host identity or a reusable credential.
type PressureProcMount struct {
	UniqueMountID uint64
	RootInode     uint64
	DeviceMajor   uint32
	DeviceMinor   uint32
}

// PressureProcPin must come from the separately reviewed host launcher.
// It binds the candidate to an exact reviewed mount and boot. It does not
// attest that a mount belongs to the approved namespace, expose initial
// host resources, or link the mount to the enrolled Incus daemon.
type PressureProcPin struct {
	Mount  PressureProcMount
	BootID string
}

func (p PressureProcPin) valid() bool {
	boot := p.BootID
	if p.Mount.UniqueMountID == 0 || p.Mount.RootInode == 0 ||
		len(boot) != 36 || boot[8] != '-' || boot[13] != '-' || boot[18] != '-' || boot[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(boot, "-", "")
	return len(compact) == 32 && nonzeroLowerHex(compact)
}

// HeldPressureCommandExecutor is a dormant host-side composition. It uses
// the fixed proc input reader and existing exact command and wire format,
// and adds pre/post held-mount and reviewed-boot checks. It never installs
// a command, opens an ambient procfs root or grants observer/enrollment trust.
// Copies share the same single in-flight attempt and source drain limit.
type HeldPressureCommandExecutor struct{ state *heldPressureCommandState }

type heldPressureCommandState struct {
	pin   PressureProcPin
	probe func(context.Context) (PressureProcMount, bool)
	run   *PressureCommandExecutor
	busy  atomic.Bool
}

// NewHeldPressureCommandExecutor borrows exactly proc; the launcher keeps it
// open until the attempt is done and supplies independently authenticated
// host, mount-namespace and daemon-to-host evidence separately. Mount-root
// status and matching boot identify only a candidate local view.
func NewHeldPressureCommandExecutor(ctx context.Context, proc *os.File, hostScope string, expected PressureProcPin) (*HeldPressureCommandExecutor, error) {
	if proc == nil || !pressureProcLive(ctx) || !pressureCommandScope.MatchString(hostScope) || !expected.valid() {
		return nil, ErrPressureCommand
	}
	root, err := proc.SyscallConn()
	if err != nil {
		return nil, ErrPressureCommand
	}
	source, err := NewPressureProcSource(proc)
	if err != nil {
		return nil, ErrPressureCommand
	}
	return newHeldPressureCommandExecutor(ctx, hostScope, expected,
		func(ctx context.Context) (PressureProcMount, bool) { return observeHeldPressureMount(ctx, root) },
		hosthealth.PressureInputs{Read: source.Read, Now: pressureCommandNow, Wait: pressureCommandWait})
}

func newHeldPressureCommandExecutor(ctx context.Context, hostScope string, expected PressureProcPin,
	probe func(context.Context) (PressureProcMount, bool), inputs hosthealth.PressureInputs) (*HeldPressureCommandExecutor, error) {
	if !pressureProcLive(ctx) || !pressureCommandScope.MatchString(hostScope) || !expected.valid() ||
		probe == nil || inputs.Read == nil || inputs.Now == nil || inputs.Wait == nil {
		return nil, ErrPressureCommand
	}
	if actual, ok := probe(ctx); !ok || actual != expected.Mount || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	read := inputs.Read
	expectedBoot := []byte(expected.BootID + "\n")
	inputs.Read = func(ctx context.Context, source hosthealth.PressureSource, limit int) ([]byte, error) {
		data, err := read(ctx, source, limit)
		if err != nil || !pressureProcLive(ctx) ||
			(source == hosthealth.PressureBootID && !bytes.Equal(data, expectedBoot)) {
			return nil, ErrPressureProc
		}
		return data, nil
	}
	run, err := newPressureCommandExecutor(hostScope, inputs)
	if err != nil {
		return nil, ErrPressureCommand
	}
	return &HeldPressureCommandExecutor{state: &heldPressureCommandState{pin: expected, probe: probe, run: run}}, nil
}

// Run accepts only one exact command with confirmed empty stdin. It does not
// publish bytes unless the same actual mount tuple matches the pin before and
// after all readings and the encoder, and the enclosed boot reads match the
// reviewed boot. Context is checked around synchronous stat calls; cancellation
// does not forcibly kill an uninterruptible kernel read.
func (c *HeldPressureCommandExecutor) Run(ctx context.Context, command string, stdin []byte) ([]byte, error) {
	if c == nil || c.state == nil || command != PressureCommand || len(stdin) != 0 || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	s := c.state
	if !s.busy.CompareAndSwap(false, true) {
		return nil, ErrPressureCommand
	}
	defer s.busy.Store(false)
	before, ok := s.probe(ctx)
	if !ok || before != s.pin.Mount || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	wire, err := s.run.Run(ctx, command, stdin)
	if err != nil || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	after, ok := s.probe(ctx)
	if !ok || after != before || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	return wire, nil
}

func heldPressureMountFromStat(st unix.Statx_t, fs unix.Statfs_t) (PressureProcMount, bool) {
	if st.Mask&heldPressureMountMask != heldPressureMountMask || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		st.Ino == 0 || st.Mnt_id == 0 || fs.Type != unix.PROC_SUPER_MAGIC ||
		st.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 || st.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return PressureProcMount{}, false
	}
	return PressureProcMount{UniqueMountID: st.Mnt_id, RootInode: st.Ino, DeviceMajor: st.Dev_major, DeviceMinor: st.Dev_minor}, true
}

func observeHeldPressureMount(ctx context.Context, root syscall.RawConn) (PressureProcMount, bool) {
	if !pressureProcLive(ctx) || root == nil {
		return PressureProcMount{}, false
	}
	var mount PressureProcMount
	var ok bool
	err := root.Control(func(fd uintptr) {
		var st unix.Statx_t
		var fs unix.Statfs_t
		flags := unix.AT_EMPTY_PATH | unix.AT_SYMLINK_NOFOLLOW | unix.AT_STATX_DONT_SYNC
		if unix.Statx(int(fd), "", flags, heldPressureMountMask, &st) == nil &&
			unix.Fstatfs(int(fd), &fs) == nil {
			mount, ok = heldPressureMountFromStat(st, fs)
		}
	})
	if err != nil || !ok || !pressureProcLive(ctx) {
		return PressureProcMount{}, false
	}
	return mount, true
}
