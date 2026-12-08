package hosthealth

import (
	"errors"
	"math"
	"strings"
	"testing"
)

const wireBoot = "2c942a5f-9d2a-4f5a-be36-8e1c2aa071b9"

const wireFixture = "{\"version\":1,\"boot_id\":\"" + wireBoot + "\"," +
	"\"memory_total_bytes\":\"18446744073709551615\",\"memory_available_bytes\":\"0\"," +
	"\"slab_unreclaimable_bytes\":null,\"memory_full\":null," +
	"\"io_full\":{\"avg10_hundredths\":0,\"avg60_hundredths\":56,\"avg300_hundredths\":10000,\"total_us\":\"18446744073709551615\"}," +
	"\"swap\":{\"in_pages\":\"0\",\"out_pages\":\"18446744073709551615\",\"elapsed_ns\":\"1000000000\"}}\n"

func TestDecodeHostPressureV1DistinguishesNullAndZero(t *testing.T) {
	got, err := DecodeHostPressureV1([]byte(wireFixture))
	if err != nil || got.BootID != wireBoot || got.MemoryTotalBytes == nil || *got.MemoryTotalBytes != math.MaxUint64 ||
		got.MemoryAvailableBytes == nil || *got.MemoryAvailableBytes != 0 || got.SlabUnreclaimableBytes != nil ||
		got.MemoryFull != nil || got.IOFull == nil ||
		*got.IOFull != (PressureFullWireV1{Avg60Hundredths: 56, Avg300Hundredths: 10000, TotalMicros: math.MaxUint64}) ||
		got.Swap == nil || *got.Swap != (SwapWindowWireV1{OutPages: math.MaxUint64, ElapsedNanos: 1_000_000_000}) {
		t.Fatalf("unexpected decoded record: %+v, %v", got, err)
	}

	sparse := "{\"swap\":null,\"io_full\":null,\"memory_full\":null,\"slab_unreclaimable_bytes\":\"0\"," +
		"\"memory_available_bytes\":null,\"memory_total_bytes\":null,\"boot_id\":\"" + wireBoot + "\",\"version\":1}\n"
	got, err = DecodeHostPressureV1([]byte(sparse))
	if err != nil || got.MemoryTotalBytes != nil || got.SlabUnreclaimableBytes == nil ||
		*got.SlabUnreclaimableBytes != 0 || got.Swap != nil || got.IOFull != nil {
		t.Fatalf("reported zero or independent missing metrics lost: %+v, %v", got, err)
	}
}

func TestDecodeHostPressureV1ExactBounds(t *testing.T) {
	fixture := strings.Replace(wireFixture, "\"1000000000\"", "\"5000000000\"", 1)
	fixture = "{" + strings.Repeat(" ", MaxHostPressureWireBytes-len(fixture)) + fixture[1:]
	got, err := DecodeHostPressureV1([]byte(fixture))
	if len(fixture) != MaxHostPressureWireBytes || err != nil || got.Swap == nil || got.Swap.ElapsedNanos != 5_000_000_000 {
		t.Fatalf("exact size/window boundary rejected: %+v, %v", got, err)
	}
	if got, err := DecodeHostPressureV1([]byte("{ " + fixture[1:])); !errors.Is(err, ErrHostPressureWire) || got != (HostPressureWireV1{}) {
		t.Fatalf("oversize became a record: %+v, %v", got, err)
	}
}

func TestDecodeHostPressureV1RefusesInvalidRecords(t *testing.T) {
	set := func(want, instead string) string { return strings.Replace(wireFixture, want, instead, 1) }
	for _, tc := range []struct{ name, raw string }{
		{"missing LF", strings.TrimSuffix(wireFixture, "\n")},
		{"CRLF", set("}\n", "}\r\n")},
		{"extra record", wireFixture + wireFixture},
		{"logical newline in object", set(",\"boot_id", ",\n\"boot_id")},
		{"leading whitespace", " " + wireFixture},
		{"trailing after object", set("}\n", "} \n")},
		{"unknown outer key", set("\"memory_full\":null,", "\"memory_full\":null,\"elsewhere\":1,")},
		{"missing outer key", set("\"memory_full\":null,", "")},
		{"duplicate version", set("\"version\":1,", "\"version\":1,\"version\":1,")},
		{"case variant key", set("\"version\"", "\"Version\"")},
		{"escaped key", set("\"version\"", "\"\\u0076ersion\"")},
		{"empty response metrics", "{\"version\":1,\"boot_id\":\"" + wireBoot + "\"," +
			"\"memory_total_bytes\":null,\"memory_available_bytes\":null,\"slab_unreclaimable_bytes\":null," +
			"\"memory_full\":null,\"io_full\":null,\"swap\":null}\n"},
		{"wrong version", set("\"version\":1", "\"version\":2")},
		{"version float", set("\"version\":1", "\"version\":1.0")},
		{"uppercase boot", set(wireBoot, strings.ToUpper(wireBoot))},
		{"nil boot UUID", set(wireBoot, "00000000-0000-0000-0000-000000000000")},
		{"malformed boot UUID", set(wireBoot, "2c942a5f-9d2a-4f5a-be36-8e1c2aa071b-")},
		{"non-ASCII", set(wireBoot, "中"+wireBoot)},
		{"numeric rather than string bytes", set("\"memory_available_bytes\":\"0\"", "\"memory_available_bytes\":0")},
		{"leading zero string", set("\"memory_available_bytes\":\"0\"", "\"memory_available_bytes\":\"00\"")},
		{"memory integer overflow", set("18446744073709551615", "18446744073709551616")},
		{"known total zero", set("\"memory_total_bytes\":\"18446744073709551615\"", "\"memory_total_bytes\":\"0\"")},
		{"available above total", strings.ReplaceAll(set("\"memory_available_bytes\":\"0\"", "\"memory_available_bytes\":\"92\""), "\"memory_total_bytes\":\"18446744073709551615\"", "\"memory_total_bytes\":\"91\"")},
		{"slab above total", strings.ReplaceAll(set("\"slab_unreclaimable_bytes\":null", "\"slab_unreclaimable_bytes\":\"2\""), "\"memory_total_bytes\":\"18446744073709551615\"", "\"memory_total_bytes\":\"1\"")},
		{"null nested total", set("\"total_us\":\"18446744073709551615\"", "\"total_us\":null")},
		{"missing nested", set("\"avg60_hundredths\":56,", "")},
		{"duplicate PSI", set("\"avg60_hundredths\":56,", "\"avg60_hundredths\":56,\"avg60_hundredths\":57,")},
		{"unknown nested PSI", set("\"avg60_hundredths\":56,", "\"wrong\":56,")},
		{"PSI fraction", set("\"avg60_hundredths\":56", "\"avg60_hundredths\":56.0")},
		{"PSI out of range", set("\"avg300_hundredths\":10000", "\"avg300_hundredths\":10001")},
		{"duplicate swap", set("\"in_pages\":\"0\",", "\"in_pages\":\"0\",\"in_pages\":\"0\",")},
		{"unknown nested swap", set("\"in_pages\":\"0\",", "\"really_bytes\":\"0\",")},
		{"swap below min", set("\"1000000000\"", "\"999999999\"")},
		{"swap above max", set("\"1000000000\"", "\"5000000001\"")},
		{"swap number instead of string", set("\"1000000000\"", "1000000000")},
		{"swap counter overflow", set("\"out_pages\":\"18446744073709551615\"", "\"out_pages\":\"18446744073709551616\"")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeHostPressureV1([]byte(tc.raw))
			if !errors.Is(err, ErrHostPressureWire) || got != (HostPressureWireV1{}) {
				t.Fatalf("invalid record passed or left partial evidence: %+v, %v", got, err)
			}
		})
	}
}
