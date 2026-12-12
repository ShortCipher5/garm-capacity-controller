//go:build linux && (amd64 || arm64)

package dircapsule

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCapsuleSocketBoundaryIsInheritedAcrossExec(t *testing.T) {
	const fixture = "GARM_TEST_DIR_SOCKET_BOUNDARY"
	switch os.Getenv(fixture) {
	case "install":
		if err := restrictCapsuleSockets(); err != nil {
			t.Fatal(err)
		}
		child := exec.Command(os.Args[0], "-test.run=^TestCapsuleSocketBoundaryIsInheritedAcrossExec$")
		child.Env = []string{fixture + "=check"}
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("boundary did not survive exec: %v\n%s", err, output)
		}
	case "check":
		for _, family := range []int{unix.AF_INET, unix.AF_UNIX} {
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("blocked capsule socket family %d: %v", family, err)
			}
			unix.Close(fd)
		}
		fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
		}
		if !errors.Is(err, unix.EAFNOSUPPORT) {
			t.Fatalf("VSOCK escaped the capsule boundary: %v", err)
		}
		// A normal io_uring_setup(0, NULL) is invalid even before the
		// sandbox. The capsule filter rejects the entry point itself.
		_, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0)
		if errno != unix.EAFNOSUPPORT {
			t.Fatalf("io_uring entry point escaped the capsule boundary: %v", errno)
		}
	default:
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCapsuleSocketBoundaryIsInheritedAcrossExec$")
		child.Env = append(os.Environ(), fixture+"=install")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("install capsule socket boundary: %v\n%s", err, output)
		}
	}
}
