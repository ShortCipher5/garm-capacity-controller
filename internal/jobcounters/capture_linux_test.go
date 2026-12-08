package jobcounters

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestCaptureKeepsUnitsAndOmissions(t *testing.T) {
	files := map[string]string{
		"cpu.stat":       "usage_usec 234\nuser_usec 201\n",
		"memory.current": "0\n",
		"io.stat":        "8:0 rbytes=999 wbytes=222\n8:1 wbytes=0 rios=7\n",
	}
	get := func(k string) (string, error) { return files[k], nil }
	p, err := capture(t.Context(), "8:1", get)
	if err != nil || p.CPUNanos == nil || *p.CPUNanos != 234000 || p.MemoryBytes == nil || *p.MemoryBytes != 0 ||
		p.DiskReadBytes != nil || p.DiskWriteBytes == nil || *p.DiskWriteBytes != 0 || p.After.Before(p.Before) {
		t.Fatal("unit conversion, coverage or measured zero lost", p, err)
	}
	p, err = capture(t.Context(), "8:2", get)
	if err != nil || p.DiskReadBytes != nil || p.DiskWriteBytes != nil {
		t.Fatal("absent device should be unknown", p, err)
	}
}

func TestCaptureRejectsCorruptOrMissingEvidence(t *testing.T) {
	for _, tc := range []struct{ file, data string }{
		{"cpu.stat", "usage_usec 1\nusage_usec 2"},
		{"cpu.stat", "usage_usec 18446744073709552"},
		{"memory.current", "-1"},
		{"memory.current", strings.Repeat("1", limit+1)},
		{"io.stat", "8:1 rbytes=1 rbytes=2"},
		{"io.stat", "8:1 rbytes=1\n8:1 wbytes=3"},
		{"io.stat", "8:1 wbytes"},
		{"io.stat", "8:2 rbytes=0"},
	} {
		p, err := capture(t.Context(), "8:1", func(k string) (string, error) {
			if k == tc.file {
				return tc.data, nil
			}
			return "", nil
		})
		if err == nil || p != (Point{}) {
			t.Fatal("released invalid observation", tc.file)
		}
	}
}

func TestCaptureSkipsUnenrolledDiskAndRejectsCancellation(t *testing.T) {
	calls := 0
	p, err := capture(t.Context(), "", func(k string) (string, error) {
		calls++
		if k == "io.stat" {
			t.Fatal("read IO without a selected device")
		}
		if k == "memory.current" {
			return "1", nil
		}
		return "", nil
	})
	if err != nil || calls != 2 || p.CPUNanos != nil {
		t.Fatal("missing CPU must not become zero", p, err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	p, err = capture(ctx, "", func(string) (string, error) { stop(); return "", nil })
	if err == nil || p != (Point{}) {
		t.Fatal("canceled capture produced data")
	}
}

func TestCaptureRefusesOrdinaryDirectory(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if p, err := Capture(t.Context(), dir, "8:1"); err == nil || p != (Point{}) {
		t.Fatal("untrusted directory accepted")
	}
	for _, bad := range []string{"08:1", "8:00", "8:", "+8:1", "8:1:1", "8:4294967296", "../8:1"} {
		if validDevice(bad) {
			t.Fatal("accepted malformed device", bad)
		}
	}
}
