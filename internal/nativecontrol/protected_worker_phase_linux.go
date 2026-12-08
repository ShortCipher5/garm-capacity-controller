//go:build linux && garm_protected_worker_phase_review

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"golang.org/x/sys/unix"
)

const workerPhaseMagic = "GARM\x00PH1"
const workerPhaseReplyBytes = len(workerPhaseMagic) + 32 + 32 + 16 + 32

// protectedWorkerPhasePin must come from the original protected owner, not
// from a job, listener announcement, or re-discovered runner. The owner must
// hold the original Worker pidfd from launch, independently bind its dispatch
// to the exact GitHub assignment, and prevent jobs from inheriting or using
// the Worker principal or its socket. The review build does not install that
// owner. A protected Worker with a new phase must use a distinct epoch.
type protectedWorkerPhasePin struct {
	pidfd      *os.File
	pid        int
	uid, gid   uint32
	jobUID     uint32
	epoch      [32]byte
	dispatch   [16]byte
	allocation jobcounters.FreshScope
}

// This result is a local-phase-bracketed whole-allocation read. It cannot be
// serialized as a GitHub service-clock window or fed to workflow evidence v1.
type localWorkerPhaseReading struct {
	epoch      [32]byte
	allocation jobcounters.FreshScope
	point      freshSample
}

// readProtectedWorkerPhase owns and always closes this one accepted AF_UNIX
// channel. It brackets one existing held-cgroup read with two distinct fresh
// positive ACTIVE replies from the pinned original Worker. There is no
// listener, owner provisioning, write authority, or publication here.
func readProtectedWorkerPhase(ctx context.Context, accepted *net.UnixConn, pin protectedWorkerPhasePin, producer *jobcounters.Producer) (localWorkerPhaseReading, error) {
	if accepted == nil {
		return localWorkerPhaseReading{}, ErrControl
	}
	defer accepted.Close()
	win, ok := newFreshWindow(time.Now(), ctx)
	if !ok || !pin.currentPeer(accepted) || !win.active(time.Now(), ctx) {
		return localWorkerPhaseReading{}, ErrControl
	}
	readCtx, cancel := context.WithDeadline(ctx, win.until)
	defer cancel()
	scope, err := producer.FreshProbeScope(readCtx)
	if err != nil || scope != pin.allocation || !win.active(time.Now(), readCtx) {
		return localWorkerPhaseReading{}, ErrControl
	}
	got, err := readWorkerPhaseExchange(readCtx, accepted, pin, func() bool { return pin.currentPeer(accepted) }, producer.ReadFreshProbe)
	if err != nil {
		return localWorkerPhaseReading{}, ErrControl
	}
	scope, err = producer.FreshProbeScope(readCtx)
	if err != nil || scope != pin.allocation || !pin.currentPeer(accepted) || !win.active(time.Now(), readCtx) {
		return localWorkerPhaseReading{}, ErrControl
	}
	return got, nil
}

func (p protectedWorkerPhasePin) currentPeer(conn *net.UnixConn) bool {
	if conn == nil || conn.RemoteAddr() == nil || conn.RemoteAddr().Network() != "unix" || p.pid <= 1 || p.pidfd == nil ||
		!separateWorkerPrincipals(uint32(os.Geteuid()), p.uid, p.gid, p.jobUID) || !workerPIDCurrent(p.pidfd, p.pid) {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || sockErr != nil || cred == nil {
		return false
	}
	return int(cred.Pid) == p.pid && cred.Uid == p.uid && cred.Gid == p.gid && workerPIDCurrent(p.pidfd, p.pid)
}

// UID inequality is a minimum necessary check; it cannot attest that the
// trusted launcher actually isolated every job child and channel descriptor.
func separateWorkerPrincipals(owner, worker, workerGID, job uint32) bool {
	return worker != 0 && workerGID != 0 && job != 0 &&
		owner != worker && owner != job && worker != job
}

func workerPIDCurrent(file *os.File, exact int) bool {
	f, e := file.SyscallConn()
	if e != nil {
		return false
	}
	current := false
	err := f.Control(func(fd uintptr) {
		// The original caller-held pidfd must still describe this PID in
		// this namespace. Pin a live process, not a mutable /proc/<pid> path.
		link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err != nil || link != "anon_inode:[pidfd]" {
			return
		}
		meta, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
		if err != nil {
			return
		}
		b, readErr := io.ReadAll(io.LimitReader(meta, 4097))
		closeErr := meta.Close()
		if readErr != nil || closeErr != nil || len(b) > 4096 {
			return
		}
		n := 0
		for _, s := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(s, "Pid:"); ok {
				n++
				if strings.TrimSpace(v) != strconv.Itoa(exact) {
					return
				}
			}
		}
		if n != 1 {
			return
		}
		events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(events, 0)
		current = err == nil && ready == 0 && events[0].Revents == 0
	})
	return err == nil && current
}

// The fixed reply does not accept job identity/selectors supplied by callers:
// the Worker uses the original pinned active-phase tuple, knows no
// wall-clock mapping, and cannot reopen a previously ended phase. The scope
// digest commits the canonical exact job/runner/descriptor fingerprint.
func workerAllocationDigest(scope jobcounters.FreshScope) [32]byte {
	raw, _ := json.Marshal(scope) // Only fixed struct, string and integer fields.
	return sha256.Sum256(append([]byte("garm-protected-worker-phase/v1\x00"), raw...))
}

func workerPhaseReply(nonce [32]byte, pin protectedWorkerPhasePin) [workerPhaseReplyBytes]byte {
	scope := workerAllocationDigest(pin.allocation)
	var b [workerPhaseReplyBytes]byte
	n := copy(b[:], workerPhaseMagic)
	n += copy(b[n:], nonce[:])
	n += copy(b[n:], pin.epoch[:])
	n += copy(b[n:], pin.dispatch[:])
	copy(b[n:], scope[:])
	return b
}

// Private split only for deterministic tests on hosts without two different
// available principals. The composition above always binds kernel peer
// credentials, real pidfd liveness, and a real custody Producer.
func readWorkerPhaseExchange(ctx context.Context, c net.Conn, pin protectedWorkerPhasePin,
	current func() bool, capture func(context.Context, jobcounters.FreshScope) (jobcounters.FreshCounters, error)) (localWorkerPhaseReading, error) {
	var none localWorkerPhaseReading
	win, ok := newFreshWindow(time.Now(), ctx)
	if !ok || !validFreshScope(pin.allocation) || pin.epoch == [32]byte{} || pin.dispatch == [16]byte{} ||
		c.SetDeadline(win.until) != nil || !current() || !win.active(time.Now(), ctx) {
		return none, ErrControl
	}
	readCtx, cancel := context.WithDeadline(ctx, win.until)
	defer cancel()
	// A blocked local socket read also stops on explicit cancellation.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	var first, last [32]byte
	if _, err := rand.Read(first[:]); err != nil {
		return none, ErrControl
	}
	if _, err := rand.Read(last[:]); err != nil || first == last {
		return none, ErrControl
	}
	exchange := func(nonce [32]byte) bool {
		if !win.active(time.Now(), readCtx) || !current() || !win.active(time.Now(), readCtx) {
			return false
		}
		if n, e := c.Write(nonce[:]); e != nil || n != len(nonce) {
			return false
		}
		var reply [workerPhaseReplyBytes]byte
		if _, e := io.ReadFull(c, reply[:]); e != nil {
			return false
		}
		expected := workerPhaseReply(nonce, pin)
		return bytes.Equal(reply[:], expected[:]) && current() && win.active(time.Now(), readCtx)
	}
	if !exchange(first) {
		return none, ErrControl
	}
	from := time.Now()
	got, err := capture(readCtx, pin.allocation)
	to := time.Now()
	if err != nil || (got.CPU == nil && got.RAM == nil) || !validFreshBracket(from, to) ||
		!exchange(last) || !win.active(time.Now(), readCtx) {
		return none, ErrControl
	}
	return localWorkerPhaseReading{pin.epoch, pin.allocation, freshSample{from, to, got}}, nil
}
