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

var ErrLifetime = errors.New("invalid pressure owner lifetime")

// Watch takes ownership of readEnd, including when validation fails. The
// launcher must create an anonymous pipe and retain its only writer. Pass
// only the reader to the child, and close the launcher's reader after spawn.
// Closing the writer, or any byte or read error, cancels the returned context.
// Parent cancellation and expiry also close the reader to unblock the watch.
//
// Notification is asynchronous: for controlled replacement the launcher must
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
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, readEnd.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY {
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
