package hosthealth

import (
	"errors"
	"strings"
	"testing"
)

const pressureFixture = "some avg10=25.30 avg60=12.04 avg300=3.07 total=651360479\n" +
	"full avg10=2.10 avg60=0.12 avg300=0.03 total=59753514\n"

const meminfoFixture = "MemTotal:        8192000 kB\n" +
	"MemFree:           51200 kB\n" +
	"MemAvailable:     614400 kB\n" +
	"KReclaimable:     250000 kB\n" +
	"Slab:            6553600 kB\n" +
	"SReclaimable:     153600 kB\n" +
	"SUnreclaim:      6400000 kB\n" +
	"HugePages_Total:       0\n"

func TestParseMemoryPressureLinuxWindows(t *testing.T) {
	got, err := ParseMemoryPressure([]byte(pressureFixture))
	want := MemoryPressure{Some: StallWindow{2530, 1204, 307, 651360479},
		Full: StallWindow{210, 12, 3, 59753514}}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}

	got, err = ParseMemoryPressure([]byte("full total=0 avg60=0.00 avg10=0.00 avg300=0.00\n" +
		"some total=18446744073709551615 avg300=1.00 avg60=99.99 avg10=100.00\n"))
	if err != nil || got.Full != (StallWindow{}) ||
		got.Some != (StallWindow{10000, 9999, 100, ^uint64(0)}) {
		t.Fatalf("unexpected valid boundary result: %+v, %v", got, err)
	}
}

func TestParseMemoryPressureRejectsUnavailableAndMalformed(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"missing", ""},
		{"only some", strings.SplitAfter(pressureFixture, "\n")[0]},
		{"truncated full row", strings.TrimSuffix(pressureFixture, "\n")},
		{"missing pct", strings.Replace(pressureFixture, "avg300=3.07 ", "", 1)},
		{"duplicate field", strings.Replace(pressureFixture, "avg300=3.07", "avg60=3.07", 1)},
		{"duplicate row", pressureFixture + strings.SplitAfter(pressureFixture, "\n")[0]},
		{"unknown row", pressureFixture + "other avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"},
		{"out of range", strings.Replace(pressureFixture, "25.30", "100.01", 1)},
		{"signed pct", strings.Replace(pressureFixture, "25.30", "-1.00", 1)},
		{"noncanonical precision", strings.Replace(pressureFixture, "25.30", "25.300", 1)},
		{"NaN", strings.Replace(pressureFixture, "25.30", "NaN", 1)},
		{"counter overflow", strings.Replace(pressureFixture, "651360479", "18446744073709551616", 1)},
		{"signed counter", strings.Replace(pressureFixture, "651360479", "+1", 1)},
		{"embedded NUL", pressureFixture + "\x00\n"},
		{"oversized", strings.Repeat(" ", maxPressureBytes) + pressureFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMemoryPressure([]byte(tc.raw))
			if !errors.Is(err, ErrMemoryPressure) || got != (MemoryPressure{}) {
				t.Fatalf("got %+v, %v; want no partial pressure sample", got, err)
			}
		})
	}
}

func TestParseMeminfoDistinguishesAvailableAndUnreclaimableSlab(t *testing.T) {
	got, err := ParseMeminfo([]byte(meminfoFixture))
	want := Meminfo{TotalBytes: 8192000 * 1024, AvailableBytes: 614400 * 1024, UnreclaimableSlabBytes: 6400000 * 1024}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	got, err = ParseMeminfo([]byte("SUnreclaim:\t0 kB\nMemAvailable: 0 kB\nMemTotal: 1 kB\n"))
	if err != nil || got != (Meminfo{TotalBytes: 1024}) {
		t.Fatalf("known zero was not preserved: %+v, %v", got, err)
	}
}

func TestParseMeminfoRejectsUnavailableAndMalformed(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"missing", ""},
		{"truncated", strings.TrimSuffix(meminfoFixture, "\n")},
		{"only total slab", strings.Replace(meminfoFixture, "SUnreclaim:      6400000 kB\n", "", 1)},
		{"only free memory", strings.Replace(meminfoFixture, "MemAvailable:     614400 kB\n", "", 1)},
		{"duplicate exact field", meminfoFixture + "SUnreclaim: 1 kB\n"},
		{"wrong unit", strings.Replace(meminfoFixture, "6400000 kB", "6400000 B", 1)},
		{"incomplete field", strings.Replace(meminfoFixture, "6400000 kB", "", 1)},
		{"negative", strings.Replace(meminfoFixture, "6400000 kB", "-1 kB", 1)},
		{"conversion overflow", strings.Replace(meminfoFixture, "6400000 kB", "18014398509481984 kB", 1)},
		{"invalid total", strings.Replace(meminfoFixture, "8192000 kB", "0 kB", 1)},
		{"bad available", strings.Replace(meminfoFixture, "614400 kB", "8192001 kB", 1)},
		{"bad slab", strings.Replace(meminfoFixture, "6400000 kB", "8192001 kB", 1)},
		{"oversized", strings.Repeat(" ", maxMeminfoBytes) + meminfoFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMeminfo([]byte(tc.raw))
			if !errors.Is(err, ErrMeminfo) || got != (Meminfo{}) {
				t.Fatalf("got %+v, %v; want no partial meminfo sample", got, err)
			}
		})
	}
}

func TestParseIOPressureSameFormatDoesNotProveResource(t *testing.T) {
	// This synthetic shape is equally valid as memory and I/O PSI. Neither
	// parser can tell whether it came from the resource or host it was labeled.
	// The trust boundary remains with the authenticated caller.
	parsedIO, ioErr := ParseIOPressure([]byte(pressureFixture))
	parsedMemory, memErr := ParseMemoryPressure([]byte(pressureFixture))
	if ioErr != nil || memErr != nil || parsedIO.Some != parsedMemory.Some || parsedIO.Full != parsedMemory.Full {
		t.Fatalf("same ABI changed by projection: I/O=%+v %v memory=%+v %v", parsedIO, ioErr, parsedMemory, memErr)
	}
	got, err := ParseIOPressure([]byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" +
		"full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"))
	if err != nil || got != (IOPressure{}) {
		t.Fatalf("known zero was not preserved: %+v, %v", got, err)
	}
}

func TestParseIOPressureRefusesMalformedAndUnknown(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"missing", ""},
		{"only some", strings.SplitAfter(pressureFixture, "\n")[0]},
		{"duplicate field", strings.Replace(pressureFixture, "avg10=25.30", "avg60=25.30", 1)},
		{"duplicate row", pressureFixture + strings.SplitAfter(pressureFixture, "\n")[0]},
		{"counter overflow", strings.Replace(pressureFixture, "651360479", "18446744073709551616", 1)},
		{"malformed", strings.Replace(pressureFixture, "avg10=25.30", "avg10=25x30", 1)},
		{"oversized", strings.Repeat(" ", maxPressureBytes) + pressureFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseIOPressure([]byte(tc.raw))
			if !errors.Is(err, ErrIOPressure) || got != (IOPressure{}) {
				t.Fatalf("got %+v, %v; want no partial I/O PSI sample", got, err)
			}
		})
	}
}

func TestParseSwapPageCountersKeepsCumulativePages(t *testing.T) {
	raw := "nr_free_pages 314159\npgpgin 30303\npgpgout 60606\npswpin 0\npswpout 21234\npgfault 18232\n"
	got, err := ParseSwapPageCounters([]byte(raw))
	if err != nil || got != (SwapPageCounters{PagesIn: 0, PagesOut: 21234}) {
		t.Fatalf("got %+v, %v; want exact swap page counters", got, err)
	}
	got, err = ParseSwapPageCounters([]byte("pswpin 0\npswpout\t0\n"))
	if err != nil || got != (SwapPageCounters{}) {
		t.Fatalf("known zero was not preserved: %+v, %v", got, err)
	}
	got, err = ParseSwapPageCounters([]byte("pswpout 18446744073709551615\npswpin 42\n"))
	if err != nil || got != (SwapPageCounters{PagesIn: 42, PagesOut: ^uint64(0)}) {
		t.Fatalf("max counter was not preserved: %+v, %v", got, err)
	}
}

func TestParseSwapPageCountersRejectsMissingDuplicatesAndInvalid(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"empty", ""},
		{"missing swapin", "pgpgin 18\npswpout 0\n"},
		{"missing swapout", "pswpin 0\npgpgout 18\n"},
		{"duplicate input", "pswpin 0\npswpout 1924\npswpin 0\n"},
		{"duplicate output", "pswpin 19\npswpout 0\npswpout 0\n"},
		{"truncated", "pswpin 0\npswpout 1"},
		{"invalid number", "pswpin 2x\npswpout 0\n"},
		{"extra unit", "pswpin 4 kB\npswpout 0\n"},
		{"signed number", "pswpin -1\npswpout 0\n"},
		{"overflow", "pswpin 0\npswpout 18446744073709551616\n"},
		{"embedded NUL", "pswpin 0\npswpout 1\x00\n"},
		{"oversized", strings.Repeat(" ", maxVMStatBytes) + "pswpin 0\npswpout 0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSwapPageCounters([]byte(tc.raw))
			if !errors.Is(err, ErrSwapCounters) || got != (SwapPageCounters{}) {
				t.Fatalf("got %+v, %v; want no partial swap sample", got, err)
			}
		})
	}
}
