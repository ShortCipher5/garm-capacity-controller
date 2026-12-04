package hosthealth

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

const (
	snapshotBoot      = "00112233-4455-6677-8899-aabbccddeeff\n"
	snapshotOtherBoot = "00112233-4455-6677-8899-aabbccddee00\n"
	snapshotPSI       = "some avg10=0.01 avg60=0.00 avg300=0.00 total=123\n" +
		"full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	snapshotMeminfo = "MemTotal: 4096 kB\nMemAvailable: 0 kB\nSUnreclaim: 2 kB\n"
)

type snapshotInputs struct {
	attempts map[PressureSource][]string
	calls    []PressureSource
	nows     []HostMonotonicNanos
	waits    []time.Duration
}

func testPressureInputs() *snapshotInputs {
	return &snapshotInputs{
		attempts: map[PressureSource][]string{
			PressureBootID:    {snapshotBoot, snapshotBoot},
			PressureMeminfo:   {snapshotMeminfo},
			PressureMemoryPSI: {snapshotPSI},
			PressureIOPSI:     {"some avg10=1.00 avg60=0.00 avg300=0.00 total=150\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=70\n"},
			PressureVMStat:    {"pswpin 1\npswpout 7\n", "pswpin 9\npswpout 7\n"},
		},
		nows: []HostMonotonicNanos{1, 1 + HostMonotonicNanos(2*time.Second)},
	}
}

func (f *snapshotInputs) inputs(t *testing.T) PressureInputs {
	t.Helper()
	return PressureInputs{
		Read: func(ctx context.Context, source PressureSource, limit int) ([]byte, error) {
			f.calls = append(f.calls, source)
			want := map[PressureSource]int{PressureBootID: pressureBootBytes,
				PressureMeminfo: maxMeminfoBytes, PressureMemoryPSI: maxPressureBytes,
				PressureIOPSI: maxPressureBytes, PressureVMStat: maxVMStatBytes}
			if want[source] != limit || limit == 0 {
				t.Fatalf("unexpected source %d / cap %d", source, limit)
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("read not given bounded context")
			}
			rows := f.attempts[source]
			if len(rows) == 0 {
				return nil, errors.New("missing sample")
			}
			f.attempts[source] = rows[1:]
			return []byte(rows[0]), nil
		},
		Now: func() (HostMonotonicNanos, error) {
			if len(f.nows) == 0 {
				t.Fatal("unexpected clock read")
			}
			n := f.nows[0]
			f.nows = f.nows[1:]
			return n, nil
		},
		Wait: func(ctx context.Context, d time.Duration) error {
			f.waits = append(f.waits, d)
			return ctx.Err()
		},
	}
}

func TestObservePressureBracketsOnlyFixedInputs(t *testing.T) {
	f := testPressureInputs()
	got, err := ObservePressure(context.Background(), "reviewed-scope-key", f.inputs(t))
	if err != nil || got.BootID != snapshotBoot[:36] || got.MemoryTotalBytes == nil ||
		*got.MemoryTotalBytes != 4194304 || got.MemoryAvailableBytes == nil ||
		*got.MemoryAvailableBytes != 0 || got.SlabUnreclaimableBytes == nil ||
		*got.SlabUnreclaimableBytes != 2048 || got.MemoryFull == nil ||
		*got.MemoryFull != (StallWindow{}) || got.IOFull == nil ||
		*got.IOFull != (StallWindow{Avg10Hundredths: 50, TotalMicros: 70}) || got.Swap == nil ||
		*got.Swap != (SwapPageInterval{Elapsed: 2 * time.Second, PagesIn: 8, PagesInPerSecond: 4}) {
		t.Fatalf("bad bounded observation: %+v, %v", got, err)
	}
	want := []PressureSource{PressureBootID, PressureVMStat, PressureMeminfo,
		PressureMemoryPSI, PressureIOPSI, PressureVMStat, PressureBootID}
	if !reflect.DeepEqual(f.calls, want) || !reflect.DeepEqual(f.waits, []time.Duration{time.Second}) {
		t.Fatalf("unbracketed reads/waits: %v, %v", f.calls, f.waits)
	}
}

func TestObservePressureKeepsIndependentMeasurements(t *testing.T) {
	f := testPressureInputs()
	f.attempts[PressureVMStat] = []string{"pswpin 1\n"} // omit the pair
	f.attempts[PressureMeminfo] = []string{"MemTotal: 4096 kB\nMemAvailable: 0 kB\n"}
	f.attempts[PressureMemoryPSI] = nil
	got, err := ObservePressure(context.Background(), "scope", f.inputs(t))
	if err != nil || got.MemoryTotalBytes == nil || got.MemoryAvailableBytes == nil ||
		*got.MemoryAvailableBytes != 0 || got.SlabUnreclaimableBytes != nil ||
		got.MemoryFull != nil || got.IOFull == nil || got.Swap != nil || len(f.waits) != 0 {
		t.Fatalf("missing field swallowed independent result: %+v, %v", got, err)
	}
}

func TestObservePressureUsesMeasuredSwapWindowAndRefusesReset(t *testing.T) {
	for _, tc := range []struct {
		change func(*snapshotInputs)
		kept   bool
	}{
		{func(f *snapshotInputs) { f.nows[1] = f.nows[0] + HostMonotonicNanos(time.Second) }, true},
		{func(f *snapshotInputs) { f.nows[1] = f.nows[0] + HostMonotonicNanos(5*time.Second) }, true},
		{func(f *snapshotInputs) { f.nows[1] = f.nows[0] + HostMonotonicNanos(time.Second) - 1 }, false},
		{func(f *snapshotInputs) { f.nows[1] = f.nows[0] + HostMonotonicNanos(5*time.Second) + 1 }, false},
		{func(f *snapshotInputs) { f.nows[1] = 0 }, false},
		{func(f *snapshotInputs) { f.attempts[PressureVMStat][1] = "pswpin 0\npswpout 7\n" }, false},
	} {
		f := testPressureInputs()
		tc.change(f)
		got, err := ObservePressure(context.Background(), "scope", f.inputs(t))
		if err != nil || (got.Swap != nil) != tc.kept || got.IOFull == nil {
			t.Fatalf("bad swap window or independent I/O loss: %+v, %v", got, err)
		}
	}
}

func TestObservePressureBootChangeCancellationAndEmptyRefuseAll(t *testing.T) {
	for _, last := range []string{snapshotOtherBoot, "", "00000000-0000-0000-0000-000000000000\n",
		"00112233-4455-6677-8899-AABBCCDDEEFF\n", snapshotBoot + "more"} {
		f := testPressureInputs()
		f.attempts[PressureBootID][1] = last
		if got, err := ObservePressure(context.Background(), "scope", f.inputs(t)); !errors.Is(err, ErrPressureSnapshot) || got != (PressureSnapshot{}) {
			t.Fatalf("invalid boot preserved values: %+v, %v", got, err)
		}
	}

	f := testPressureInputs()
	ctx, cancel := context.WithCancel(context.Background())
	inputs := f.inputs(t)
	r := inputs.Read
	inputs.Read = func(ctx context.Context, source PressureSource, limit int) ([]byte, error) {
		if source == PressureIOPSI {
			cancel()
		}
		return r(ctx, source, limit)
	}
	defer cancel()
	if got, err := ObservePressure(ctx, "scope", inputs); !errors.Is(err, ErrPressureSnapshot) || got != (PressureSnapshot{}) {
		t.Fatalf("canceled attempt preserved values: %+v, %v", got, err)
	}

	f = testPressureInputs()
	f.attempts = map[PressureSource][]string{PressureBootID: {snapshotBoot, snapshotBoot}}
	if got, err := ObservePressure(context.Background(), "scope", f.inputs(t)); !errors.Is(err, ErrPressureSnapshot) || got != (PressureSnapshot{}) {
		t.Fatalf("empty attempt became current: %+v, %v", got, err)
	}
}

func TestObservePressureNeverInventsElapsedTime(t *testing.T) {
	f := testPressureInputs()
	inputs := f.inputs(t)
	inputs.Now = nil
	got, err := ObservePressure(context.Background(), "scope", inputs)
	if err != nil || got.Swap != nil || got.MemoryFull == nil || len(f.waits) != 0 {
		t.Fatalf("missing monotonic clock affected independent metrics: %+v, %v", got, err)
	}
	for _, source := range f.calls {
		if source == PressureVMStat {
			t.Fatal("read swap without a monotonic clock")
		}
	}
}
