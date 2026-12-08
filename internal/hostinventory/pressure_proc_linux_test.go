package hostinventory

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

func pressureProcFixture(read func(context.Context, string, int) ([]byte, error)) *PressureProcSource {
	return &PressureProcSource{state: &pressureProcState{read: read}}
}

func TestPressureProcNilAndZeroHandlesFailClosed(t *testing.T) {
	for _, reader := range []*PressureProcSource{nil, {}, {state: &pressureProcState{}}} {
		if got, err := reader.Read(context.Background(), hosthealth.PressureBootID, 37); got != nil || !errors.Is(err, ErrPressureProc) {
			t.Fatal("uninitialized handle returned data")
		}
	}
}

func TestPressureProcRejectsNonProcDescriptors(t *testing.T) {
	if got, err := NewPressureProcSource(nil); got != nil || !errors.Is(err, ErrPressureProc) {
		t.Fatal("nil descriptor accepted")
	}
	for _, directory := range []bool{true, false} {
		var root *os.File
		var err error
		if directory {
			root, err = os.Open(t.TempDir())
		} else {
			root, err = os.CreateTemp(t.TempDir(), "synthetic-proc")
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := NewPressureProcSource(root); got != nil || !errors.Is(err, ErrPressureProc) {
			t.Error("non-procfs synthetic descriptor accepted")
		}
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := NewPressureProcSource(root); got != nil || !errors.Is(err, ErrPressureProc) {
			t.Error("closed descriptor accepted")
		}
	}
}

func TestPressureProcReadSelectsOnlyFixedFilesAndHardCaps(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		source hosthealth.PressureSource
		path   string
		limit  int
	}{
		{hosthealth.PressureBootID, "sys/kernel/random/boot_id", 37},
		{hosthealth.PressureMeminfo, "meminfo", 64 << 10},
		{hosthealth.PressureMemoryPSI, "pressure/memory", 4 << 10},
		{hosthealth.PressureIOPSI, "pressure/io", 4 << 10},
		{hosthealth.PressureVMStat, "vmstat", 64 << 10},
	} {
		source := pressureProcFixture(func(ctx context.Context, path string, limit int) ([]byte, error) {
			if path != tc.path || limit != tc.limit || !pressureProcLive(ctx) {
				return nil, errors.New("wrong selector or deadline")
			}
			return []byte("synthetic"), nil
		})
		for _, limit := range []int{tc.limit + 1, 0, -1} {
			if got, err := source.Read(ctx, tc.source, limit); got != nil || !errors.Is(err, ErrPressureProc) {
				t.Fatalf("source %d accepted unsupported limit %d", tc.source, limit)
			}
		}
		for i := 0; i < 2; i++ {
			if got, err := source.Read(ctx, tc.source, tc.limit); err != nil || string(got) != "synthetic" {
				t.Fatalf("source %d read %q: %v", tc.source, got, err)
			}
		}
	}
	none := pressureProcFixture(func(context.Context, string, int) ([]byte, error) {
		return []byte("must not be reached"), nil
	})
	if got, err := none.Read(ctx, hosthealth.PressureSource(255), 1); got != nil || !errors.Is(err, ErrPressureProc) {
		t.Fatal("unknown selector reached source")
	}
}

func TestPressureProcReadRefusesOverflowPartialAndEmpty(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"1234567", "1234567"},
		{"12345678", "12345678"},
		{"123456789", ""},
	} {
		got, err := readPressureProcBytes(ctx, strings.NewReader(tc.raw), 8)
		if tc.want == "" {
			if got != nil || !errors.Is(err, ErrPressureProc) {
				t.Fatalf("empty/overflow returned a prefix: %q, %v", got, err)
			}
		} else if err != nil || string(got) != tc.want {
			t.Fatalf("bounded read lost bytes: %q, %v", got, err)
		}
	}
	refused := pressureProcFixture(func(context.Context, string, int) ([]byte, error) {
		return []byte("part"), errors.New("short read")
	})
	if got, err := refused.Read(ctx, hosthealth.PressureBootID, 37); got != nil || !errors.Is(err, ErrPressureProc) {
		t.Fatal("reader error returned a prefix")
	}
}

func TestPressureProcCopiesShareTheCancelledReadersDrainSlot(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var attempts atomic.Int32
	reader := pressureProcFixture(func(context.Context, string, int) ([]byte, error) {
		if attempts.Add(1) != 1 {
			return []byte("unexpected repeated read"), nil
		}
		close(started)
		<-release // harmless synthetic blocked kernel read
		return []byte("discard"), nil
	})
	// Copy while the source has never been used, as an external caller can.
	alias := *reader
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	complete := make(chan error, 1)
	go func() {
		out, err := reader.Read(ctx, hosthealth.PressureMeminfo, 1024)
		if out != nil {
			err = errors.New("cancellation leaked bytes")
		}
		complete <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("synthetic read did not start")
	}
	if out, err := alias.Read(context.Background(), hosthealth.PressureMeminfo, 1024); out != nil || !errors.Is(err, ErrPressureProc) {
		t.Fatal("copy started another read while the original was blocked")
	}
	cancel()
	select {
	case err := <-complete:
		if !errors.Is(err, ErrPressureProc) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation waited for the blocked read")
	}
	for _, handle := range []*PressureProcSource{reader, &alias} {
		if out, err := handle.Read(context.Background(), hosthealth.PressureMeminfo, 1024); out != nil || !errors.Is(err, ErrPressureProc) {
			t.Fatal("a copied handle started another read while the canceled worker drained")
		}
	}
	if attempts.Load() != 1 {
		t.Fatalf("wanted one in-flight kernel read, got %d", attempts.Load())
	}
	independent := pressureProcFixture(func(context.Context, string, int) ([]byte, error) {
		return []byte("other root"), nil
	})
	if out, err := independent.Read(context.Background(), hosthealth.PressureMeminfo, 1024); err != nil || string(out) != "other root" {
		t.Fatalf("a separately constructed source inherited the busy slot: %q, %v", out, err)
	}
}
