package remotedisktelemetry

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testIncusStreamPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	pair := [2]*net.UnixConn{}
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "incus-attested-stream-test")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = conn.(*net.UnixConn)
		t.Cleanup(func() { _ = conn.Close() })
	}
	return pair[0], pair[1]
}

// The optional generic kernel fixtures must not make a supported read-only
// build depend on a modern ancillary option. Skip only Linux's known
// unsupported-option errors, and verify runtime refusal on that same socket.
// The dedicated actual Incus packaged fixture does not use this helper.
func requireGenericIncusWriterKernel(t *testing.T, recv *net.UnixConn) {
	t.Helper()
	raw, err := recv.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var capability error
	if err := raw.Control(func(fd uintptr) {
		capability = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSPIDFD, 1)
	}); err != nil {
		t.Fatal(err)
	}
	switch {
	case errors.Is(capability, unix.ENOPROTOOPT), errors.Is(capability, unix.EOPNOTSUPP):
		if configureIncusWriterCredentials(recv, false) {
			t.Fatal("runtime accepted an unavailable writer-credential control")
		}
		t.Skipf("kernel does not support SO_PASSPIDFD: %v", capability)
	case capability != nil:
		t.Fatalf("kernel could not enable SO_PASSPIDFD: %v", capability)
	case !configureIncusWriterCredentials(recv, false):
		t.Fatal("both kernel per-fragment credentials and pidfd are required")
	}
}

func TestIncusWriterCapturesEveryPartialAndFreshStream(t *testing.T) {
	for range 2 {
		recv, sender := testIncusStreamPair(t)
		requireGenericIncusWriterKernel(t, recv)
		reader := &incusWriterConn{Conn: recv, socket: recv, pid: int32(os.Getpid()), uid: uint32(os.Getuid()), current: func() bool { return true }}
		if _, err := sender.Write([]byte("abcde")); err != nil {
			t.Fatal(err)
		}
		if _, err := sender.Write([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		_ = sender.Close()
		var result strings.Builder
		for {
			var part [2]byte // splits one kernel skb across reads
			n, err := reader.Read(part[:])
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal("verified stream reported unknown", err)
			}
			result.Write(part[:n])
		}
		if result.String() != "abcde1234" {
			t.Fatal("missing or changed attributed response bytes")
		}
	}
}

func TestIncusWriterRejectsAnyFragmentWrittenByAnotherLiveProcess(t *testing.T) {
	recv, sender := testIncusStreamPair(t)
	requireGenericIncusWriterKernel(t, recv)
	reader := &incusWriterConn{Conn: recv, socket: recv, pid: int32(os.Getpid()), uid: uint32(os.Getuid()), current: func() bool { return true }}
	if _, err := sender.Write([]byte("original")); err != nil {
		t.Fatal(err)
	}
	inherited, err := sender.File()
	if err != nil {
		t.Fatal(err)
	}
	defer inherited.Close()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestIncusForeignWriterFixture$")
	child.Env = append(os.Environ(), "GCC_TEST_INCUS_FOREIGN_WRITER=1")
	child.ExtraFiles = []*os.File{inherited}
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	ready, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = child.Wait() }()
	var confirmation [1]byte
	if _, err := io.ReadFull(ready, confirmation[:]); err != nil || confirmation[0] != 1 {
		t.Fatal("independent in-test writer did not queue a fragment", err)
	}
	// Both writers queued bytes into the same stream while both stay alive.
	// The kernel may combine same-writer skbs only. No foreign byte should
	// have been exposed in this or the next Read.
	var dst [128]byte
	_ = reader.SetReadDeadline(time.Now().Add(time.Second))
	n, err := reader.Read(dst[:])
	if err != nil || string(dst[:n]) != "original" {
		t.Fatal("wrong credentials changed or contaminated the accepted prefix", n, err)
	}
	for i := range dst {
		dst[i] = 'x'
	}
	n, err = reader.Read(dst[:])
	if n != 0 || err != ErrLocalDaemonCustody || dst[0] != 'x' {
		t.Fatal("foreign stream fragment reached the HTTP parser", n, err)
	}
}

func TestIncusForeignWriterFixture(t *testing.T) {
	if os.Getenv("GCC_TEST_INCUS_FOREIGN_WRITER") != "1" {
		t.Skip("disposable writer subprocess only")
	}
	socket := os.NewFile(3, "inherited-disposable-stream")
	defer socket.Close()
	if _, err := socket.Write([]byte("different-writer")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestIncusWriterRejectsPreProofDataAndLeavesDestinationUntouched(t *testing.T) {
	recv, sender := testIncusStreamPair(t)
	// Queue bytes before opting into kernel labels, then require both
	// controls. The wrapper may not treat retroactively enabled options
	// as proof for data already in the socket.
	if _, err := sender.Write([]byte("prior")); err != nil {
		t.Fatal(err)
	}
	// Try to enable both controls after data has already been queued.
	// Unavailable controls must not relax this unconditionally negative test.
	_ = configureIncusWriterCredentials(recv, false)
	reader := &incusWriterConn{Conn: recv, socket: recv, pid: int32(os.Getpid()), uid: uint32(os.Getuid()), current: func() bool { return true }}
	p := []byte("untouched")
	n, err := reader.Read(p)
	if n != 0 || err != ErrLocalDaemonCustody || string(p) != "untouched" {
		t.Fatal("unproven queued data was exposed", n, err)
	}
}

// This always runs, including on Linux versions without SO_PASSPIDFD. A
// stream with legacy peer credentials alone must never reach the parser.
func TestIncusWriterNoLegacyCredentialFallback(t *testing.T) {
	recv, sender := testIncusStreamPair(t)
	raw, err := recv.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var setup error
	if err := raw.Control(func(fd uintptr) {
		setup = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
	}); err != nil || setup != nil {
		t.Fatal("legacy credentials unavailable", err, setup)
	}
	if _, err := sender.Write([]byte("partial proof")); err != nil {
		t.Fatal(err)
	}
	reader := &incusWriterConn{Conn: recv, socket: recv, pid: int32(os.Getpid()), uid: uint32(os.Getuid()), current: func() bool { return true }}
	p := []byte("untouched")
	if n, err := reader.Read(p); n != 0 || err != ErrLocalDaemonCustody || string(p) != "untouched" {
		t.Fatal("legacy SCM_CREDENTIALS substituted for missing pidfd", n, err)
	}
}
