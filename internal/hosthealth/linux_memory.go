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
)

var (
	ErrMemoryPressure = errors.New("Linux memory pressure unavailable or malformed")
	ErrMeminfo        = errors.New("Linux meminfo unavailable or malformed")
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

// MemoryPressure follows the Linux PSI distinction: some runnable work was
// stalled vs all non-idle work was stalled. Neither number is RAM utilization.
type MemoryPressure struct {
	Some StallWindow
	Full StallWindow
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
	if !validText(raw, maxPressureBytes) {
		return MemoryPressure{}, ErrMemoryPressure
	}
	var result MemoryPressure
	var some, full bool
	for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		fields := strings.Fields(string(row))
		if len(fields) != 5 {
			return MemoryPressure{}, ErrMemoryPressure
		}
		value, ok := parseWindow(fields[1:])
		if !ok {
			return MemoryPressure{}, ErrMemoryPressure
		}
		switch {
		case fields[0] == "some" && !some:
			result.Some, some = value, true
		case fields[0] == "full" && !full:
			result.Full, full = value, true
		default:
			return MemoryPressure{}, ErrMemoryPressure
		}
	}
	if !some || !full {
		return MemoryPressure{}, ErrMemoryPressure
	}
	return result, nil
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
	if !validText(raw, maxMeminfoBytes) {
		return Meminfo{}, ErrMeminfo
	}
	var values [3]uint64
	var seen uint8
	for _, row := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		key, body, ok := strings.Cut(string(row), ":")
		if !ok || key == "" {
			return Meminfo{}, ErrMeminfo
		}
		var i uint8
		switch key {
		case "MemTotal":
			i = 0
		case "MemAvailable":
			i = 1
		case "SUnreclaim":
			i = 2
		default:
			continue
		}
		bit := uint8(1) << i
		if seen&bit != 0 {
			return Meminfo{}, ErrMeminfo
		}
		seen |= bit
		fields := strings.Fields(body)
		if len(fields) != 2 || fields[1] != "kB" {
			return Meminfo{}, ErrMeminfo
		}
		kib, ok := decimal(fields[0])
		if !ok || kib > math.MaxUint64/1024 {
			return Meminfo{}, ErrMeminfo
		}
		values[i] = kib * 1024
	}
	if seen != 0b111 || values[0] == 0 || values[1] > values[0] || values[2] > values[0] {
		return Meminfo{}, ErrMeminfo
	}
	return Meminfo{values[0], values[1], values[2]}, nil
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
