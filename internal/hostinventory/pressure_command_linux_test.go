package hostinventory

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

const pressureCommandFixtureBoot = "10293847-1234-5678-9abc-def012345678"

func pressureCommandFixtureInputs() hosthealth.PressureInputs {
	reads := 0
	ticks := hosthealth.HostMonotonicNanos(1_000_000_000)
	return hosthealth.PressureInputs{
		Now: func() (hosthealth.HostMonotonicNanos, error) {
			v := ticks
			ticks += 1_500_000_000
			return v, nil
		},
		Wait: func(ctx context.Context, d time.Duration) error {
			if !pressureProcLive(ctx) || d != time.Second {
				return ErrPressureCommand
			}
			return nil
		},
		Read: func(_ context.Context, s hosthealth.PressureSource, _ int) ([]byte, error) {
			switch s {
			case hosthealth.PressureBootID:
				return []byte(pressureCommandFixtureBoot + "\n"), nil
			case hosthealth.PressureMeminfo:
				return []byte("MemTotal: 10 kB\nMemAvailable: 0 kB\nSUnreclaim: 1 kB\n"), nil
			case hosthealth.PressureMemoryPSI:
				return []byte("some avg10=0.00 avg60=25.00 avg300=1.00 total=5012345\n" +
					"full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"), nil
			case hosthealth.PressureIOPSI:
				return nil, ErrPressureCommand
			case hosthealth.PressureVMStat:
				reads++
				if reads == 1 {
					return []byte("pswpin 40\npswpout 2\n"), nil
				}
				return []byte("pswpin 43\npswpout 2\n"), nil
			default:
				return nil, ErrPressureCommand
			}
		},
	}
}

func TestPressureCommandComposesExactBracketAndCompleteWire(t *testing.T) {
	inputs := pressureCommandFixtureInputs()
	baseRead := inputs.Read
	var calls []hosthealth.PressureSource
	inputs.Read = func(ctx context.Context, s hosthealth.PressureSource, maxBytes int) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		left := time.Until(deadline)
		if maxBytes <= 0 || !ok || left <= 0 || left > 12*time.Second {
			t.Fatal("a pressure input was not bounded")
		}
		calls = append(calls, s)
		return baseRead(ctx, s, maxBytes)
	}
	command, err := newPressureCommandExecutor("synthetic-host", inputs)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := command.Run(context.Background(), PressureCommand, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []hosthealth.PressureSource{
		hosthealth.PressureBootID, hosthealth.PressureVMStat, hosthealth.PressureMeminfo,
		hosthealth.PressureMemoryPSI, hosthealth.PressureIOPSI, hosthealth.PressureVMStat, hosthealth.PressureBootID,
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("wrong read bracket: %v", calls)
	}
	got, err := hosthealth.DecodeHostPressureV1(wire)
	if err != nil || got.BootID != pressureCommandFixtureBoot || got.MemoryAvailableBytes == nil ||
		*got.MemoryAvailableBytes != 0 || got.SlabUnreclaimableBytes == nil || *got.SlabUnreclaimableBytes != 1024 ||
		got.MemoryFull == nil || got.MemoryFull.Avg60Hundredths != 0 || got.IOFull != nil ||
		got.Swap == nil || *got.Swap != (hosthealth.SwapWindowWireV1{InPages: 3, ElapsedNanos: 1_500_000_000}) {
		t.Fatalf("exact wire not preserved: %s (%v)", wire, err)
	}
}

func TestPressureCommandRefusesInvalidInvocationWithoutReading(t *testing.T) {
	inputs := pressureCommandFixtureInputs()
	inputs.Read = func(context.Context, hosthealth.PressureSource, int) ([]byte, error) {
		t.Fatal("a refused invocation touched the reader")
		return nil, ErrPressureCommand
	}
	cmd, err := newPressureCommandExecutor("synthetic-host", inputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command string
		stdin   []byte
	}{{"", nil}, {PressureCommand + " --version", nil}, {" " + PressureCommand, nil},
		{PressureCommand + "\n", nil}, {"garm-host-headroom-v1", nil}, {PressureCommand, []byte("\n")}} {
		if got, err := cmd.Run(context.Background(), tc.command, tc.stdin); got != nil || !errors.Is(err, ErrPressureCommand) {
			t.Fatalf("invalid fixed request returned bytes: %q, %v", got, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, canceled := range []context.Context{nil, ctx} {
		if got, err := cmd.Run(canceled, PressureCommand, nil); got != nil || !errors.Is(err, ErrPressureCommand) {
			t.Fatal("canceled invocation returned bytes")
		}
	}
	if cmd, err := NewPressureCommandExecutor(nil, "synthetic-host"); cmd != nil || !errors.Is(err, ErrPressureCommand) {
		t.Fatal("missing procfs root accepted")
	}
	if cmd, err := newPressureCommandExecutor("../other scope", inputs); cmd != nil || !errors.Is(err, ErrPressureCommand) {
		t.Fatal("inexact scope accepted")
	}
}

func TestPressureCommandRefusesCancellationBootDriftAndMissingMetrics(t *testing.T) {
	for _, caseName := range []string{"cancel on closing boot", "closing boot changed", "no metrics"} {
		t.Run(caseName, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			inputs := pressureCommandFixtureInputs()
			baseRead, boots := inputs.Read, 0
			inputs.Read = func(readCtx context.Context, source hosthealth.PressureSource, n int) ([]byte, error) {
				if d, ok := readCtx.Deadline(); !ok || !d.Equal(deadline) {
					t.Fatal("shorter caller deadline not preserved")
				}
				if source == hosthealth.PressureBootID {
					boots++
					if boots == 2 {
						if caseName == "cancel on closing boot" {
							cancel()
						} else if caseName == "closing boot changed" {
							return []byte("10293847-1234-5678-9abc-def012345679\n"), nil
						}
					}
				} else if caseName == "no metrics" {
					return nil, ErrPressureCommand
				}
				return baseRead(readCtx, source, n)
			}

			cmd, err := newPressureCommandExecutor("synthetic-host", inputs)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := cmd.Run(ctx, PressureCommand, nil); got != nil || !errors.Is(err, ErrPressureCommand) {
				t.Fatalf("refused attempt returned bytes: %q, %v", got, err)
			}
			if boots != 2 {
				t.Fatalf("did not exercise closing boot check: %d", boots)
			}
		})
	}
}

func TestPressureCommandAliasCannotStartNestedAttempt(t *testing.T) {
	inputs := pressureCommandFixtureInputs()
	read := inputs.Read
	var alias PressureCommandExecutor
	var checked bool
	inputs.Read = func(ctx context.Context, s hosthealth.PressureSource, n int) ([]byte, error) {
		// Reenter only once via a value copied before the outer invocation.
		if !checked {
			checked = true
			if got, err := alias.Run(ctx, PressureCommand, nil); got != nil || !errors.Is(err, ErrPressureCommand) {
				t.Fatal("copied executor started an overlapping attempt")
			}
		}
		return read(ctx, s, n)
	}
	cmd, err := newPressureCommandExecutor("synthetic-host", inputs)
	if err != nil {
		t.Fatal(err)
	}
	alias = *cmd
	if _, err = cmd.Run(context.Background(), PressureCommand, nil); err != nil || !checked {
		t.Fatalf("outer invocation failed: %v", err)
	}
}
