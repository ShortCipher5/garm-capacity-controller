package hosthealth

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

// MaxHostPressureWireBytes includes the framing LF. This decoder consumes
// completed bytes only; the transport must enforce its own cap and exit rules.
const MaxHostPressureWireBytes = 4096

var ErrHostPressureWire = errors.New("invalid garm-host-pressure-v1 response")

// HostPressureWireV1 is parsed wire data, not a host or boot observation, an
// authenticated identity, or permission to publish. Nil means not reported.
type HostPressureWireV1 struct {
	BootID                 string
	MemoryTotalBytes       *uint64
	MemoryAvailableBytes   *uint64
	SlabUnreclaimableBytes *uint64
	MemoryFull             *PressureFullWireV1
	IOFull                 *PressureFullWireV1
	Swap                   *SwapWindowWireV1
}

// PressureFullWireV1 holds exact hundredths of one percent and cumulative
// microseconds, not utilization or attribution to a job or device.
type PressureFullWireV1 struct {
	Avg10Hundredths  uint16
	Avg60Hundredths  uint16
	Avg300Hundredths uint16
	TotalMicros      uint64
}

// SwapWindowWireV1 holds page deltas over a producer-measured window. It has
// no page size or attestation that the producer used a monotonic clock.
type SwapWindowWireV1 struct {
	InPages      uint64
	OutPages     uint64
	ElapsedNanos uint64
}

// DecodeHostPressureV1 decodes exactly one ASCII JSON object followed by LF.
// It does not run a command, inspect a host, check transport success, or
// establish that the payload came from the claimed boot.
func DecodeHostPressureV1(raw []byte) (HostPressureWireV1, error) {
	if len(raw) < 3 || len(raw) > MaxHostPressureWireBytes ||
		raw[0] != '{' || raw[len(raw)-2] != '}' || raw[len(raw)-1] != '\n' {
		return HostPressureWireV1{}, ErrHostPressureWire
	}
	for _, c := range raw[:len(raw)-1] {
		// All valid wire strings consist of literal ASCII keys, UUID
		// characters, or decimal digits. Escapes are not needed.
		if c != '\t' && (c < ' ' || c > '~' || c == '\\') {
			return HostPressureWireV1{}, ErrHostPressureWire
		}
	}
	f, ok := wireObject(raw[:len(raw)-1], "version", "boot_id", "memory_total_bytes",
		"memory_available_bytes", "slab_unreclaimable_bytes", "memory_full", "io_full", "swap")
	if !ok || string(f["version"]) != "1" {
		return HostPressureWireV1{}, ErrHostPressureWire
	}
	boot, ok := wireBootID(f["boot_id"])
	if !ok {
		return HostPressureWireV1{}, ErrHostPressureWire
	}
	total, totalOK := wireOptionalDecimal(f["memory_total_bytes"])
	avail, availOK := wireOptionalDecimal(f["memory_available_bytes"])
	slab, slabOK := wireOptionalDecimal(f["slab_unreclaimable_bytes"])
	memoryFull, memoryOK := wireFull(f["memory_full"])
	ioFull, ioOK := wireFull(f["io_full"])
	swap, swapOK := wireSwap(f["swap"])
	if !totalOK || !availOK || !slabOK || !memoryOK || !ioOK || !swapOK ||
		(total == nil && avail == nil && slab == nil && memoryFull == nil && ioFull == nil && swap == nil) ||
		(total != nil && (*total == 0 || (avail != nil && *avail > *total) || (slab != nil && *slab > *total))) {
		return HostPressureWireV1{}, ErrHostPressureWire
	}
	return HostPressureWireV1{
		BootID: boot, MemoryTotalBytes: total, MemoryAvailableBytes: avail,
		SlabUnreclaimableBytes: slab, MemoryFull: memoryFull, IOFull: ioFull, Swap: swap,
	}, nil
}

func wireObject(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage, len(names))
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !slices.Contains(names, key) {
			return nil, false
		}
		if _, exists := out[key]; exists {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		out[key] = value
	}
	last, err := d.Token()
	return out, err == nil && last == json.Delim('}') && d.InputOffset() == int64(len(raw)) && len(out) == len(names)
}

func wireBootID(raw []byte) (string, bool) {
	if len(raw) != 38 || raw[0] != '"' || raw[37] != '"' {
		return "", false
	}
	uuid := raw[1:37]
	nonzero := false
	for i, c := range uuid {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return "", false
			}
			nonzero = nonzero || c != '0'
		}
	}
	return string(uuid), nonzero
}

func wireDecimal(raw []byte, quoted bool) (uint64, bool) {
	if quoted {
		if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
			return 0, false
		}
		raw = raw[1 : len(raw)-1]
	}
	if len(raw) == 0 || len(raw) > 20 || (len(raw) > 1 && raw[0] == '0') {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	return n, err == nil
}

func wireOptionalDecimal(raw []byte) (*uint64, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	n, ok := wireDecimal(raw, true)
	return &n, ok
}

func wireFull(raw []byte) (*PressureFullWireV1, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	f, ok := wireObject(raw, "avg10_hundredths", "avg60_hundredths", "avg300_hundredths", "total_us")
	if !ok {
		return nil, false
	}
	a, aOK := wireDecimal(f["avg10_hundredths"], false)
	b, bOK := wireDecimal(f["avg60_hundredths"], false)
	c, cOK := wireDecimal(f["avg300_hundredths"], false)
	total, totalOK := wireDecimal(f["total_us"], true)
	if !aOK || !bOK || !cOK || !totalOK || a > 10000 || b > 10000 || c > 10000 {
		return nil, false
	}
	return &PressureFullWireV1{Avg10Hundredths: uint16(a), Avg60Hundredths: uint16(b),
		Avg300Hundredths: uint16(c), TotalMicros: total}, true
}

func wireSwap(raw []byte) (*SwapWindowWireV1, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	f, ok := wireObject(raw, "in_pages", "out_pages", "elapsed_ns")
	if !ok {
		return nil, false
	}
	in, inOK := wireDecimal(f["in_pages"], true)
	out, outOK := wireDecimal(f["out_pages"], true)
	ns, nsOK := wireDecimal(f["elapsed_ns"], true)
	if !inOK || !outOK || !nsOK || ns < 1_000_000_000 || ns > 5_000_000_000 {
		return nil, false
	}
	return &SwapWindowWireV1{InPages: in, OutPages: out, ElapsedNanos: ns}, true
}
