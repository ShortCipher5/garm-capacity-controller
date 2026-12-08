//go:build linux && go1.26

package incussetup

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var errBridgeDPKGWorkerCleanupUnconfirmed = errors.New("dpkg worker cleanup unconfirmed; abandon this one-shot owner")

// bridgeDPKGWorkerCompletion is a dormant post-spawn scope. Trusted launch
// code must supply the direct child returned by its own launch and the exact
// parent read end from os.Pipe, with its parent write end already closed. It
// transfers both exclusively: no alternate Wait, Release, Close, or reader.
// This cannot establish provenance or clean up descendants. The caller must
// already have independent outer containment and abandon the attempt on
// cleanup-unconfirmed, never allocate a replacement worker from that scope.
type bridgeDPKGWorkerCompletion struct {
	owner *bridgeDPKGWorkerCompletionOwner
}

type bridgeDPKGWorkerCompletionOwner struct {
	used    atomic.Bool
	child   *os.Process
	stdout  *os.File
	binding bridgeDPKGWorkerBinding
}

func ownBridgeDPKGWorkerCompletion(child *os.Process, exactStdout *os.File, binding bridgeDPKGWorkerBinding) bridgeDPKGWorkerCompletion {
	return bridgeDPKGWorkerCompletion{owner: &bridgeDPKGWorkerCompletionOwner{child: child, stdout: exactStdout, binding: binding}}
}

// finish consumes the owner; callers create it once and may not create a
// second owner for the same child or pipe.
func (h bridgeDPKGWorkerCompletion) finish(ctx context.Context, deadline time.Time) (out bridgeDPKGWorkerCapture, resultErr error) {
	o := h.owner
	if o == nil || !o.used.CompareAndSwap(false, true) {
		return out, errBridgeDPKGWorkerResult
	}
	closeStdout := func() {
		if o.stdout != nil {
			if err := o.stdout.Close(); err != nil {
				out, resultErr = bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerCleanupUnconfirmed
			}
		}
	}
	defer func() {
		closeStdout()
		if resultErr == nil && (ctx == nil || ctx.Err() != nil || !time.Now().Before(deadline)) {
			out, resultErr = bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerResult
		}
	}()
	if o.child == nil {
		return out, errBridgeDPKGWorkerCleanupUnconfirmed
	}

	// WithHandle borrows the Go-held pidfd for this exact Process object.
	// Duplicate under that borrow; never resolve or signal a numeric PID.
	pidfd := -1
	var dupErr error
	handleErr := o.child.WithHandle(func(fd uintptr) {
		pidfd, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	})
	if handleErr != nil || dupErr != nil || pidfd < 0 {
		// The supervisor cannot safely signal or wait without an outer bound.
		// Keep cleanup explicitly with the existing outer scope.
		return out, errBridgeDPKGWorkerCleanupUnconfirmed
	}
	defer func() {
		if unix.Close(pidfd) != nil {
			out, resultErr = bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerCleanupUnconfirmed
		}
	}()

	// Always exactly one Wait, even after parent cancellation. A buffered
	// publication lets it exit if a stopped caller can no longer receive.
	// If the kernel never finishes, the outer scope must be abandoned.
	reaped := make(chan *bridgeDPKGWorkerExit, 1)
	go func() {
		exit, _ := reapBridgeDPKGWorkerResultChild(o.child)
		reaped <- exit
	}()
	fail := func() (bridgeDPKGWorkerCapture, error) {
		// Do not let a child or descendant holding stdout keep the pipe open.
		// Signal the direct child only; this is NOT a containment operation.
		_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		select {
		case exit := <-reaped:
			if exit != nil {
				return bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerResult
			}
		default:
		}
		return bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerCleanupUnconfirmed
	}
	if ctx == nil || ctx.Err() != nil || deadline.IsZero() || !time.Now().Before(deadline) || o.stdout == nil || !o.binding.valid() {
		return fail()
	}
	// Trusted launch computes the absolute deadline from its local monotonic
	// clock before spawn. The parent may impose an even earlier deadline.
	// Neither finishing stdout nor arriving here starts a new budget.
	scope, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	deadline, _ = scope.Deadline()
	if st, err := o.stdout.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 || o.stdout.SetReadDeadline(deadline) != nil {
		return fail()
	}
	woke := make(chan struct{})
	stopWake := context.AfterFunc(scope, func() {
		_ = o.stdout.SetReadDeadline(time.Now())
		close(woke)
	})
	pending, err := drainBridgeDPKGWorkerResult(scope, o.child, o.stdout, o.binding)
	if !stopWake() {
		<-woke // no callback will touch the read end after return
	}
	if err != nil || scope.Err() != nil || !time.Now().Before(deadline) {
		return fail()
	}
	select {
	case exit := <-reaped:
		// #723 only returns a receipt for exit zero. A missing receipt
		// intentionally cannot prove whether reaping or exit itself failed.
		if exit == nil {
			return fail()
		}
		if !time.Now().Before(deadline) {
			return out, errBridgeDPKGWorkerResult
		}
		return acceptBridgeDPKGWorkerResult(scope, pending, exit, o.binding)
	case <-scope.Done():
		return fail()
	}
}
