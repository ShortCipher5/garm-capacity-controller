package remotedisktelemetry

import (
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testRawLocalSamplerSocketPair(t *testing.T, kind int) [2]int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fds
}

func TestInstalledSamplerPreflightRejectsMissingAndWrongInheritedRoles(t *testing.T) {
	held, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	notDir, err := os.CreateTemp(t.TempDir(), "not-a-directory")
	if err != nil {
		t.Fatal(err)
	}
	defer notDir.Close()
	dir := int(held.Fd())
	valid := testRawLocalSamplerSocketPair(t, unix.SOCK_SEQPACKET)
	stream := testRawLocalSamplerSocketPair(t, unix.SOCK_STREAM)
	datagram := testRawLocalSamplerSocketPair(t, unix.SOCK_DGRAM)
	for _, pair := range [][2]int{valid, stream, datagram} {
		defer unix.Close(pair[0])
		defer unix.Close(pair[1])
	}
	if !inspectLocalSamplerDescriptors(dir, valid[0]) {
		t.Fatal("the exact inherited FD shape was refused")
	}
	wrongPairs := [][2]int{
		{-1, valid[0]}, {dir, -1}, {dir, dir}, {int(notDir.Fd()), valid[0]},
		{valid[0], dir}, {dir, stream[0]}, {dir, datagram[0]}, {dir, 1},
	}
	// Some local execution jails allow inherited socketpairs but not fresh
	// Unix socket creation. Always exercise the inherited negative roles;
	// the native hosted lane additionally checks the unconnected socket.
	unconnected, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		defer unix.Close(unconnected)
		wrongPairs = append(wrongPairs, [2]int{dir, unconnected})
	} else if err == unix.EPERM && os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Log("ambient sandbox forbids the optional unconnected Unix socket fixture")
	} else {
		t.Fatal(err)
	}
	for _, wrong := range wrongPairs {
		if x, err := adoptLocalSamplerDescriptors(wrong[0], wrong[1]); x != nil || !errors.Is(err, ErrLocalStartup) {
			t.Fatal("missing, inverted or incorrect kernel descriptor roles passed preflight")
		}
	}
	if !inspectLocalSamplerDescriptors(dir, valid[0]) {
		t.Fatal("refusing unrelated descriptors consumed them")
	}
}

func TestInstalledSamplerPreflightAdoptsOnlyTrustedDescriptorRoles(t *testing.T) {
	dir, err := unix.Open(t.TempDir(), unix.O_DIRECTORY|unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	pair := testRawLocalSamplerSocketPair(t, unix.SOCK_SEQPACKET)
	defer unix.Close(pair[1])
	installed, err := adoptLocalSamplerDescriptors(dir, pair[0])
	if err != nil {
		unix.Close(pair[0])
		unix.Close(dir)
		t.Fatal(err)
	}
	defer installed.close()
	if _, err := unix.FcntlInt(uintptr(pair[0]), unix.F_GETFD, 0); err != unix.EBADF {
		t.Fatal("raw proof FD stayed open after adopting Go-owned transport")
	}
	f, err := installed.directory.Stat()
	if err != nil || !f.IsDir() {
		t.Fatal("held directory unavailable")
	}
	if err := installed.connect.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(pair[1], []byte{3}); err != nil {
		t.Fatal(err)
	}
	var message [1]byte
	if n, err := installed.connect.Read(message[:]); n != 1 || err != nil || message != [1]byte{3} {
		t.Fatal("only the exact inherited owner connection should be adopted", n, err)
	}
	installed.close()
	if _, err := installed.directory.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("the installed preflight leaked its held directory")
	}
}
