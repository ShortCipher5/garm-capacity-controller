package hostpressurehistory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

type testAuthority struct{ review enrolledmonitoring.Review }

func (a *testAuthority) Current(context.Context, string) (enrolledmonitoring.Review, error) {
	return a.review, nil
}

type testSampler struct {
	sample enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]
	err    error
}

func (s *testSampler) ReadEnrolledSample(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	obs := s.sample
	obs.ObservedAt = time.Now()
	return obs, s.err
}
func TestRecorderBindingAndGaps(t *testing.T) {
	digest := func(s string) string { return strings.Repeat(s, 64) }
	e := enrolledmonitoring.Enrollment{HostID: "host", ReviewID: "review", ReviewRevision: digest("1"), ConnectionID: "ssh", ConnectionRevision: 1,
		OriginSHA256: digest("2"), ScopeSHA256: digest("3"), DaemonSPKISHA256: digest("4"), IncusClientSPKISHA256: digest("5")}
	o := enrolledmonitoring.Observer{Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
		ServerSPKISHA256: digest("6"), ClientSPKISHA256: digest("7"), BootID: "01000000-0000-0000-0000-000000000000"}
	now := time.Now()
	a := &testAuthority{enrolledmonitoring.Review{Allowed: true, Enrollment: e, Observer: o, Generation: 1, IncusAt: now, ObserverAt: now}}
	memory := uint64(0)
	s := &testSampler{sample: enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: o, Value: hosthealth.HostPressureWireV1{
		BootID: o.BootID, MemoryAvailableBytes: &memory, IOFull: &hosthealth.PressureFullWireV1{Avg10Hundredths: 1234}}}}
	h, _ := New(1, 4)
	r, err := NewRecorder(h, enrolledmonitoring.OptIn{Enabled: true, Enrollment: e, Observer: o}, a, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Capture(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.err = errors.New("sampler absent")
	if err := r.Capture(context.Background()); err == nil {
		t.Fatal("accepted outage")
	}
	s.err = nil
	s.sample.Value.BootID = "02000000-0000-0000-0000-000000000000"
	if err := r.Capture(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	s.sample.Value.BootID = o.BootID
	a.review.Enrollment.ConnectionRevision++
	if err := r.Capture(context.Background()); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal(err)
	}
	rows, err := h.Recent(r.scope, now, 4)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	got := rows[0]
	if got.BootID != o.BootID || got.MemoryAvailableBytes != (Measurement{true, 0}) ||
		got.IOFullAvg10Hundredths != (Measurement{true, 1234}) || got.MemoryFullAvg10Hundredths.Available {
		t.Fatalf("wrong mapping: %+v", got)
	}
}
