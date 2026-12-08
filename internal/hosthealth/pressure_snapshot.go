package hosthealth

import (
	"context"
	"errors"
	"regexp"
	"time"
)

// PressureSource names the only reads permitted by this orchestration.
// An eventual approved reader must map these selectors to fixed host
// sources, not to paths supplied over the wire.
type PressureSource uint8

const (
	PressureBootID PressureSource = iota + 1
	PressureMeminfo
	PressureMemoryPSI
	PressureIOPSI
	PressureVMStat
)

// PressureInputs are injected. Read must enforce maxBytes before returning
// and honor cancellation; a slice's size is checked again here. Now must
// come from the same host monotonic clock domain as the reads. Wait must
// honor cancellation. None of these interfaces establishes provenance.
type PressureInputs struct {
	Read func(context.Context, PressureSource, int) ([]byte, error)
	Now  func() (HostMonotonicNanos, error)
	Wait func(context.Context, time.Duration) error
}

type PressureSnapshot struct {
	BootID                 string
	MemoryTotalBytes       *uint64
	MemoryAvailableBytes   *uint64
	SlabUnreclaimableBytes *uint64
	MemoryFull             *StallWindow
	IOFull                 *StallWindow
	Swap                   *SwapPageInterval
}

var ErrPressureSnapshot = errors.New("host pressure snapshot unavailable")

const (
	pressureBootBytes = 37
	pressureMinSwap   = time.Second
	pressureMaxSwap   = 5 * time.Second
)

var pressureBootPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$`)

func readPressureSource(ctx context.Context, inputs PressureInputs, source PressureSource, limit int) []byte {
	if ctx.Err() != nil {
		return nil
	}
	raw, err := inputs.Read(ctx, source, limit)
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return nil
	}
	return raw
}

func readPressureBoot(ctx context.Context, inputs PressureInputs) string {
	raw := readPressureSource(ctx, inputs, PressureBootID, pressureBootBytes)
	if len(raw) != pressureBootBytes || !pressureBootPattern.Match(raw) {
		return ""
	}
	boot := string(raw[:len(raw)-1])
	if boot == "00000000-0000-0000-0000-000000000000" {
		return ""
	}
	return boot
}

func readPressureSwap(ctx context.Context, inputs PressureInputs) (HostMonotonicNanos, SwapPageCounters, bool) {
	if inputs.Now == nil || inputs.Wait == nil {
		return 0, SwapPageCounters{}, false
	}
	raw := readPressureSource(ctx, inputs, PressureVMStat, maxVMStatBytes)
	if raw == nil {
		return 0, SwapPageCounters{}, false
	}
	at, err := inputs.Now()
	if err != nil || ctx.Err() != nil {
		return 0, SwapPageCounters{}, false
	}
	counters, err := ParseSwapPageCounters(raw)
	return at, counters, err == nil
}

// ObservePressure brackets one bounded attempt with two boot reads. The
// hostScope is only a caller-supplied continuity key for the arithmetic,
// not authenticated API output. Before publishing anything an approved
// reader must separately prove host procfs, reviewed same-session identity
// and a current lease. Do not use this snapshot for admission or scaling.
func ObservePressure(ctx context.Context, hostScope string, inputs PressureInputs) (PressureSnapshot, error) {
	if ctx == nil || ctx.Err() != nil || hostScope == "" || inputs.Read == nil {
		return PressureSnapshot{}, ErrPressureSnapshot
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	boot := readPressureBoot(ctx, inputs)
	if boot == "" {
		return PressureSnapshot{}, ErrPressureSnapshot
	}

	out := PressureSnapshot{BootID: boot}
	beforeAt, before, beforeOK := readPressureSwap(ctx, inputs)
	if p, err := ParseMeminfoFields(readPressureSource(ctx, inputs, PressureMeminfo, maxMeminfoBytes)); err == nil {
		out.MemoryTotalBytes = p.TotalBytes
		out.MemoryAvailableBytes = p.AvailableBytes
		out.SlabUnreclaimableBytes = p.UnreclaimableSlabBytes
	}
	if p, err := ParseMemoryPressure(readPressureSource(ctx, inputs, PressureMemoryPSI, maxPressureBytes)); err == nil {
		out.MemoryFull = &p.Full
	}
	if p, err := ParseIOPressure(readPressureSource(ctx, inputs, PressureIOPSI, maxPressureBytes)); err == nil {
		out.IOFull = &p.Full
	}
	if beforeOK && ctx.Err() == nil && inputs.Wait(ctx, pressureMinSwap) == nil {
		if afterAt, after, ok := readPressureSwap(ctx, inputs); ok {
			id := HostBootIdentity{Host: hostScope, Boot: boot}
			first := SwapPageCounterSample{Identity: id, At: beforeAt, Counters: before}
			last := SwapPageCounterSample{Identity: id, At: afterAt, Counters: after}
			if pair, err := MeasureSwapPageInterval(&first, last); err == nil &&
				pair.Elapsed >= pressureMinSwap && pair.Elapsed <= pressureMaxSwap {
				out.Swap = &pair
			}
		}
	}

	if readPressureBoot(ctx, inputs) != boot || ctx.Err() != nil ||
		out.MemoryTotalBytes == nil && out.MemoryAvailableBytes == nil && out.SlabUnreclaimableBytes == nil &&
			out.MemoryFull == nil && out.IOFull == nil && out.Swap == nil {
		return PressureSnapshot{}, ErrPressureSnapshot
	}
	return out, nil
}
