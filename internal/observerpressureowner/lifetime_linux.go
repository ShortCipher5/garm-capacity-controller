//go:build linux

// Package observerpressureowner monitors a trusted inherited lifetime pipe.
// It does not attest topology, authenticate a launcher, or fence operations.
package observerpressureowner

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// WatchInherited takes ownership of the dedicated anonymous pipe reader passed
// by a trusted launcher via exec.ExtraFiles. Call it at child startup, before
// spawning other processes. Descriptors 0 through 2 are never consumed.
// ExtraFiles may supply a blocking descriptor. Set nonblocking before NewFile
// so the Go runtime can register it for deadlines and interruptible reads.
// The launcher must not share the open file description with another reader.
func WatchInherited(parent context.Context, fd int, expires time.Time) (context.Context, context.CancelFunc, error) {
	reader, err := inheritedLifetimeReader(fd)
	if err != nil {
		return nil, nil, err
	}
	return Watch(parent, reader, expires)
}

func inheritedLifetimeReader(fd int) (*os.File, error) {
	if fd < 3 {
		return nil, ErrLifetime
	}
	bad := func() (*os.File, error) {
		_ = syscall.Close(fd)
		return nil, ErrLifetime
	}
	var st syscall.Stat_t
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY ||
		syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return bad()
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC); errno != 0 {
		return bad()
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		return bad()
	}
	reader := os.NewFile(uintptr(fd), "pressure-owner-lifetime")
	if reader == nil {
		return bad()
	}
	return reader, nil
}

var ErrLifetime = errors.New("invalid pressure owner lifetime")

// Watch takes ownership of readEnd, including when validation fails. The
// launcher must create an anonymous pipe and retain its only writer. Pass
// only the pollable nonblocking reader to the child, and close the launcher's reader after spawn.
// Closing the writer, or any byte or read error, cancels the returned context.
// Parent cancellation and expiry also close the reader to unblock the watch.
//
// A preclosed writer or already queued byte is refused synchronously. Any
// loss after the initial read is asynchronous: for controlled replacement the launcher must
// close the writer and wait for the old child to exit before mutating authority
// or starting a replacement. This context is not an atomic operation fence.
func Watch(parent context.Context, readEnd *os.File, expires time.Time) (context.Context, context.CancelFunc, error) {
	bad := func() (context.Context, context.CancelFunc, error) {
		if readEnd != nil {
			_ = readEnd.Close()
		}
		return nil, nil, ErrLifetime
	}
	if parent == nil || parent.Err() != nil || readEnd == nil || !time.Now().Before(expires) {
		return bad()
	}
	info, err := readEnd.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return bad()
	}
	raw, err := readEnd.SyscallConn()
	if err != nil {
		return bad()
	}
	var quiet bool
	if err := raw.Control(func(fd uintptr) {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY || flags&syscall.O_NONBLOCK == 0 {
			return
		}
		// A direct nonblocking read (not RawConn.Read, which may poll)
		// distinguishes a live silent writer from a queued byte or EOF.
		var b [1]byte
		for {
			_, err := syscall.Read(int(fd), b[:])
			if err != syscall.EINTR {
				quiet = err == syscall.EAGAIN
				return
			}
		}
	}); err != nil || !quiet {
		return bad()
	}
	if err := readEnd.SetReadDeadline(expires); err != nil || parent.Err() != nil || !time.Now().Before(expires) {
		return bad()
	}
	ctx, cancel := context.WithDeadline(parent, expires)
	go func() {
		<-ctx.Done()
		_ = readEnd.Close()
	}()
	go func() {
		var unexpected [1]byte
		_, _ = readEnd.Read(unexpected[:])
		cancel()
	}()
	return ctx, cancel, nil
}
