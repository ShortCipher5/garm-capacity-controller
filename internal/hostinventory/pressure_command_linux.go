package hostinventory

import (
	"context"
	"errors"
	"math"
	"os"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"golang.org/x/sys/unix"
)

const PressureCommand = "garm-host-pressure-v1"

var ErrPressureCommand = errors.New("fixed host pressure command unavailable")

var pressureCommandScope = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// PressureCommandExecutor composes a fixed read with the shared boot-bracketed
// snapshot and encoder. It does not provision a host, attest identity or
// authorize a command/session. Copies share one in-flight attempt guard.
type PressureCommandExecutor struct {
	state *pressureCommandState
}

type pressureCommandState struct {
	scope  string
	inputs hosthealth.PressureInputs
	busy   atomic.Bool
}

// NewPressureCommandExecutor borrows a separately reviewed, already-opened
// procfs root and accepts the exact host locator for local continuity only.
// Neither the descriptor, local monotonic clock nor locator proves host
// provenance. The caller keeps the directory open and must enforce the
// reviewed forced-command, enrollment and transport boundary separately.
func NewPressureCommandExecutor(proc *os.File, hostScope string) (*PressureCommandExecutor, error) {
	if !pressureCommandScope.MatchString(hostScope) {
		return nil, ErrPressureCommand
	}
	source, err := NewPressureProcSource(proc)
	if err != nil {
		return nil, ErrPressureCommand
	}
	return newPressureCommandExecutor(hostScope, hosthealth.PressureInputs{
		Read: source.Read, Now: pressureCommandNow, Wait: pressureCommandWait,
	})
}

func newPressureCommandExecutor(hostScope string, inputs hosthealth.PressureInputs) (*PressureCommandExecutor, error) {
	if !pressureCommandScope.MatchString(hostScope) || inputs.Read == nil || inputs.Now == nil || inputs.Wait == nil {
		return nil, ErrPressureCommand
	}
	return &PressureCommandExecutor{state: &pressureCommandState{scope: hostScope, inputs: inputs}}, nil
}

// Run accepts the exact command and no arguments, and must be passed the
// entire stdin after the caller confirms EOF. It neither invokes a shell nor
// writes output; a refused, canceled or expired attempt yields no bytes.
func (c *PressureCommandExecutor) Run(ctx context.Context, command string, stdin []byte) ([]byte, error) {
	if c == nil || c.state == nil || command != PressureCommand || len(stdin) != 0 || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	state := c.state
	if !state.busy.CompareAndSwap(false, true) {
		return nil, ErrPressureCommand
	}
	defer state.busy.Store(false)
	snapshot, err := hosthealth.ObservePressure(ctx, state.scope, state.inputs)
	if err != nil || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	wire, err := hosthealth.EncodePressureSnapshotV1(snapshot)
	if err != nil || !pressureProcLive(ctx) {
		return nil, ErrPressureCommand
	}
	return wire, nil
}

func pressureCommandNow() (hosthealth.HostMonotonicNanos, error) {
	var at unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &at) != nil || at.Sec < 0 || at.Nsec < 0 || at.Nsec >= 1_000_000_000 {
		return 0, ErrPressureCommand
	}
	ns := uint64(at.Nsec)
	if uint64(at.Sec) > (math.MaxUint64-ns)/1_000_000_000 {
		return 0, ErrPressureCommand
	}
	return hosthealth.HostMonotonicNanos(uint64(at.Sec)*1_000_000_000 + ns), nil
}

func pressureCommandWait(ctx context.Context, duration time.Duration) error {
	if duration <= 0 || !pressureProcLive(ctx) {
		return ErrPressureCommand
	}
	wait := time.NewTimer(duration)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return ErrPressureCommand
	case <-wait.C:
		if !pressureProcLive(ctx) {
			return ErrPressureCommand
		}
		return nil
	}
}
