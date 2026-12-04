// Package hosthealth decodes observations collected by a separately trusted
// Linux host reader. The parsers do not open procfs, select a host, verify
// freshness, or distinguish host procfs from cgroup, container, or synthetic
// data. A consumer must establish those boundaries before publishing readings.
package hosthealth

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"strings"
)

const (
	maxPressureBytes = 4 << 10
	maxMeminfoBytes  = 64 << 10
	maxVMStatBytes   = 64 << 10
)

var (
	ErrMemoryPressure = errors.New("Linux memory pressure unavailable or malformed")
	ErrMeminfo        = errors.New("Linux meminfo unavailable or malformed")
	ErrIOPressure     = errors.New("Linux I/O pressure unavailable or malformed")
	ErrSwapCounters   = errors.New("Linux swap counters unavailable or malformed")
)

// StallWindow stores exact hundredths of one percent (1 = 0.01%, 10000 =
// 100%) over the kernel's 10/60/300 second windows. TotalMicros is cumulative
// stall time, not a rate. Keep samples within the same verified host boot
// before computing differences.
type StallWindow struct {
	Avg10Hundredths  uint16
	Avg60Hundredths  uint16
	Avg300Hundredths uint16
	TotalMicros      uint64
}

// MemoryPressure follows the Linux PSI distinction: at least one task was
// stalled vs all non-idle tasks were stalled. Neither is RAM utilization.
type MemoryPressure struct {
	Some StallWindow
	Full StallWindow
}

// IOPressure holds kernel I/O stall windows, not disk throughput or an
// attribution to any job, device, or swap activity.
type IOPressure struct {
	Some StallWindow
	Full StallWindow
}

// SwapPageCounters holds cumulative pages swapped into and out of memory,
// not byte counts, a rate, or the current swap footprint.
type SwapPageCounters struct {
	PagesIn  uint64
	PagesOut uint64
}

// Meminfo stores selected Linux /proc/meminfo entries in bytes. Available is a
// kernel estimate, not free RAM. UnreclaimableSlab is SUnreclaim, not the whole
// Slab value or KReclaimable. Zero is valid only after successful parsing.
type Meminfo struct {
	TotalBytes             uint64
	AvailableBytes         uint64
	UnreclaimableSlabBytes uint64
}

// ParseMemoryPressure reads the memory PSI some/full text format. Both rows
// must be present exactly once. Unsupported or partial PSI is an error, not
// evidence of zero pressure. CPU PSI and cgroup PSI can share this text format;
// only the caller can prove where these bytes came from.
func ParseMemoryPressure(raw []byte) (MemoryPressure, error) {
	rows, ok := parsePressure(raw)
	if !ok {
		return MemoryPressure{}, ErrMemoryPressure
	}
	return MemoryPressure(rows), nil
}

// ParseIOPressure reads the PSI some/full format expected in /proc/pressure/io.
// It cannot infer the resource or host origin from that shape; callers must
// independently bind these bytes to the correct host path, not relabel a
// memory, CPU or cgroup sample.
func ParseIOPressure(raw []byte) (IOPressure, error) {
	rows, ok := parsePressure(raw)
	if !ok {
		return IOPressure{}, ErrIOPressure
	}
	return IOPressure(rows), nil
}

type pressureRows struct {
	Some StallWindow
	Full StallWindow
}

func parsePressure(raw []byte) (pressureRows, bool) {
	if !validText(raw, maxPressureBytes) {
		return pressureRows{}, false
	}
	var result pressureRows
	var some, full bool
	for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		fields := strings.Fields(string(row))
		if len(fields) != 5 {
			return pressureRows{}, false
		}
		value, ok := parseWindow(fields[1:])
		if !ok {
			return pressureRows{}, false
		}
		switch {
		case fields[0] == "some" && !some:
			result.Some, some = value, true
		case fields[0] == "full" && !full:
			result.Full, full = value, true
		default:
			return pressureRows{}, false
		}
	}
	if !some || !full {
		return pressureRows{}, false
	}
	return result, true
}

func parseWindow(fields []string) (StallWindow, bool) {
	var values [3]uint16
	var seen uint8
	var total uint64
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return StallWindow{}, false
		}
		var i uint8
		switch key {
		case "avg10":
			i = 0
		case "avg60":
			i = 1
		case "avg300":
			i = 2
		case "total":
			i = 3
		default:
			return StallWindow{}, false
		}
		bit := uint8(1) << i
		if seen&bit != 0 {
			return StallWindow{}, false
		}
		seen |= bit
		if i == 3 {
			total, ok = decimal(value)
		} else {
			values[i], ok = percentHundredths(value)
		}
		if !ok {
			return StallWindow{}, false
		}
	}
	return StallWindow{values[0], values[1], values[2], total}, seen == 0b1111
}

func percentHundredths(value string) (uint16, bool) {
	whole, fraction, ok := strings.Cut(value, ".")
	if !ok || len(whole) > 3 || len(fraction) != 2 {
		return 0, false
	}
	n, ok := decimal(whole)
	f, fractionOK := decimal(fraction)
	if !ok || !fractionOK || n > 100 || n*100+f > 10000 {
		return 0, false
	}
	return uint16(n*100 + f), true
}

// ParseMeminfo requires MemTotal, MemAvailable and SUnreclaim. Selected fields
// must occur once and use the Linux kernel's kB spelling (1024 bytes). Unused
// rows, including kernel-version-specific fields, do not supply evidence.
func ParseMeminfo(raw []byte) (Meminfo, error) {
	v, err := ParseMeminfoFields(raw)
	if err != nil || v.TotalBytes == nil || v.AvailableBytes == nil || v.UnreclaimableSlabBytes == nil {
		return Meminfo{}, ErrMeminfo
	}
	return Meminfo{*v.TotalBytes, *v.AvailableBytes, *v.UnreclaimableSlabBytes}, nil
}

// MeminfoFields contains optional byte counts. Nil means unavailable, never zero.
type MeminfoFields struct {
	TotalBytes, AvailableBytes, UnreclaimableSlabBytes *uint64
}

// ParseMeminfoFields decodes each named field independently. Invalid record
// framing refuses the entire input. Missing, malformed, or duplicate fields
// are unavailable, as are zero total or counts exceeding an observed total.
// This parser makes no claim about where or when the bytes were obtained.
func ParseMeminfoFields(raw []byte) (MeminfoFields, error) {
	if !validText(raw, maxMeminfoBytes) {
		return MeminfoFields{}, ErrMeminfo
	}
	var out MeminfoFields
	var seen uint8
	for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		key, body, ok := strings.Cut(string(row), ":")
		if !ok || key == "" {
			return MeminfoFields{}, ErrMeminfo
		}
		var dest **uint64
		var bit uint8
		switch key {
		case "MemTotal":
			dest, bit = &out.TotalBytes, 1
		case "MemAvailable":
			dest, bit = &out.AvailableBytes, 2
		case "SUnreclaim":
			dest, bit = &out.UnreclaimableSlabBytes, 4
		default:
			continue
		}
		if seen&bit != 0 {
			*dest = nil
			continue
		}
		seen |= bit
		fields := strings.Fields(body)
		if len(fields) != 2 || fields[1] != "kB" {
			continue
		}
		kib, ok := decimal(fields[0])
		if !ok || kib > math.MaxUint64/1024 {
			continue
		}
		value := kib * 1024
		*dest = &value
	}
	if out.TotalBytes != nil {
		total := *out.TotalBytes
		if total == 0 {
			out.TotalBytes = nil
		} else {
			if out.AvailableBytes != nil && *out.AvailableBytes > total {
				out.AvailableBytes = nil
			}
			if out.UnreclaimableSlabBytes != nil && *out.UnreclaimableSlabBytes > total {
				out.UnreclaimableSlabBytes = nil
			}
		}
	}
	return out, nil
}

// ParseSwapPageCounters reads only pswpin and pswpout from /proc/vmstat.
// Both must be present exactly once. A consumer must match the authenticated
// host and boot, measure elapsed time and verify host page size before deriving
// throughput from successive samples; this package only decodes the counters.
func ParseSwapPageCounters(raw []byte) (SwapPageCounters, error) {
	if !validText(raw, maxVMStatBytes) {
		return SwapPageCounters{}, ErrSwapCounters
	}
	var values [2]uint64
	var seen uint8
	for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		fields := strings.Fields(string(row))
		if len(fields) == 0 {
			return SwapPageCounters{}, ErrSwapCounters
		}
		var i uint8
		switch fields[0] {
		case "pswpin":
			i = 0
		case "pswpout":
			i = 1
		default:
			continue
		}
		bit := uint8(1) << i
		if len(fields) != 2 || seen&bit != 0 {
			return SwapPageCounters{}, ErrSwapCounters
		}
		seen |= bit
		n, ok := decimal(fields[1])
		if !ok {
			return SwapPageCounters{}, ErrSwapCounters
		}
		values[i] = n
	}
	if seen != 0b11 {
		return SwapPageCounters{}, ErrSwapCounters
	}
	return SwapPageCounters{PagesIn: values[0], PagesOut: values[1]}, nil
}

func validText(raw []byte, max int) bool {
	if len(raw) == 0 || len(raw) > max || raw[len(raw)-1] != '\n' {
		return false
	}
	for _, b := range raw {
		if b != '\n' && b != '\t' && (b < ' ' || b > '~') {
			return false
		}
	}
	return true
}

func decimal(value string) (uint64, bool) {
	if len(value) == 0 || len(value) > 20 {
		return 0, false
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	return n, err == nil
}
