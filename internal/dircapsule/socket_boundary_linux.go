//go:build linux

package dircapsule

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The network namespace owns the IP path. Some Linux socket families are
// independent of that path. Keep them out of the capsule and its descendants,
// including alternate syscall ABIs and io_uring socket creation.
func restrictCapsuleSockets() error {
	var architecture uint32
	switch runtime.GOARCH {
	case "amd64":
		architecture = unix.AUDIT_ARCH_X86_64
	case "arm64":
		architecture = unix.AUDIT_ARCH_AARCH64
	default:
		return ErrAttachment
	}
	const load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	const equal = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	const ret = unix.BPF_RET | unix.BPF_K
	const deny = unix.SECCOMP_RET_ERRNO | uint32(unix.EAFNOSUPPORT)
	// seccomp_data: syscall number at byte 0, architecture at byte 4,
	// low word of the first argument at byte 16 on both supported ABIs.
	insns := []unix.SockFilter{
		{Code: load, K: 4},
		{Code: equal, Jt: 1, K: architecture},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: load, K: 0},
		// x32 uses the amd64 audit ID with a separate syscall number bit.
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: 1 << 30},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	for _, call := range []uint32{unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER} {
		insns = append(insns, unix.SockFilter{Code: equal, Jf: 1, K: call}, unix.SockFilter{Code: ret, K: deny})
	}
	insns = append(insns,
		unix.SockFilter{Code: equal, Jt: 2, K: unix.SYS_SOCKET},
		unix.SockFilter{Code: equal, Jt: 1, K: unix.SYS_SOCKETPAIR},
		unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW},
		unix.SockFilter{Code: load, K: 16},
	)
	for _, family := range []uint32{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK, unix.AF_PACKET} {
		insns = append(insns, unix.SockFilter{Code: equal, Jf: 1, K: family}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	}
	insns = append(insns, unix.SockFilter{Code: ret, K: deny})
	program := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs before capsule socket filter: %w", err)
	}
	thread, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(insns)
	if errno != 0 {
		return fmt.Errorf("install synchronized capsule socket filter: %w", errno)
	}
	if thread != 0 {
		return fmt.Errorf("capsule socket filter could not synchronize thread %d: %w", thread, ErrAttachment)
	}
	return nil
}
