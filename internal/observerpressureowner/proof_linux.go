//go:build linux

package observerpressureowner

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const proofLifetime = 5 * time.Second

// ProofWindow is the short boot-relative window to which a canonical writer
// observation is bound. Capture it before contacting the writer. An old
// successful response cannot mint a new interval or revive an expired child.
type ProofWindow struct{ expires int64 }

func CaptureProofWindow() (ProofWindow, error) {
	now, err := proofClock()
	if err != nil {
		return ProofWindow{}, ErrLifetime
	}
	return ProofWindow{now + proofLifetime.Nanoseconds()}, nil
}

func proofClock() (int64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &now); err != nil {
		return 0, err
	}
	return now.Nano(), nil
}

func (s *Supervisor) renewProof(g *Generation, proof ProofWindow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := proofClock()
	if g == nil || s.active != g || g.writer == nil || err != nil ||
		proof.expires <= now || proof.expires-now > proofLifetime.Nanoseconds() ||
		g.writer.SetWriteDeadline(time.Now().Add(250*time.Millisecond)) != nil {
		return ErrLifetime
	}
	var frame [8]byte
	binary.BigEndian.PutUint64(frame[:], uint64(proof.expires))
	if n, err := g.writer.Write(frame[:]); err != nil || n != len(frame) {
		return ErrLifetime
	}
	return nil
}

// WatchInheritedProof consumes the sole authenticated supervisor's expiry
// stream. No collection or dashboard authority exists until the first fresh
// frame. EOF, invalid, stale or missed proof permanently withdraws this child.
func WatchInheritedProof(parent context.Context, fd int, expires time.Time) (context.Context, context.CancelFunc, error) {
	reader, err := inheritedLifetimeReader(fd)
	if err != nil {
		return nil, nil, err
	}
	return watchProof(parent, reader, expires)
}

func watchProof(parent context.Context, reader *os.File, expires time.Time) (context.Context, context.CancelFunc, error) {
	bad := func() (context.Context, context.CancelFunc, error) {
		_ = reader.Close()
		return nil, nil, ErrLifetime
	}
	if parent == nil || parent.Err() != nil || !time.Now().Before(expires) {
		return bad()
	}
	start, err := proofClock()
	if err != nil {
		return bad()
	}
	ctx, cancel := context.WithDeadline(parent, expires)
	stop := context.AfterFunc(ctx, func() { _ = reader.Close() })
	closeWatch := func() {
		cancel()
		stop()
		_ = reader.Close()
	}
	last, err := readProof(reader, start+proofLifetime.Nanoseconds(), 0)
	if err != nil || ctx.Err() != nil {
		closeWatch()
		return nil, nil, ErrLifetime
	}
	fresh := &atomic.Int64{}
	fresh.Store(last)
	authority := context.WithValue(ctx, proofExpiryKey{}, fresh)
	go func() {
		for {
			next, err := readProof(reader, last, last)
			if err != nil {
				closeWatch()
				return
			}
			fresh.Store(next)
			last = next
		}
	}()
	return authority, closeWatch, nil
}

func readProof(reader *os.File, until, last int64) (int64, error) {
	now, err := proofClock()
	if err != nil || now >= until || reader.SetReadDeadline(time.Now().Add(time.Duration(until-now))) != nil {
		return 0, ErrLifetime
	}
	var frame [8]byte
	if _, err := io.ReadFull(reader, frame[:]); err != nil {
		return 0, ErrLifetime
	}
	next := int64(binary.BigEndian.Uint64(frame[:]))
	now, err = proofClock()
	if err != nil || now >= until || next <= now || next <= last || next-now > proofLifetime.Nanoseconds() {
		return 0, ErrLifetime
	}
	return next, nil
}

type proofExpiryKey struct{}

// ProofFresh complements cancellation at publication gates (including after
// machine suspend). Ordinary, non-installed contexts do not use this lease.
func ProofFresh(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	if expiry, ok := ctx.Value(proofExpiryKey{}).(*atomic.Int64); ok {
		now, err := proofClock()
		return err == nil && now < expiry.Load()
	}
	return true
}
