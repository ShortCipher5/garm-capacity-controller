//go:build linux

package observerview

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

type capturedPressureHistoryStock struct{}

func (capturedPressureHistoryStock) Observe(context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{}, nil
}

func TestCapturedPressureHistoryBearerReadFencesRestoredEnrollment(t *testing.T) {
	const token = "00000000000000000000000000000000000000000000000000000000000000aa"
	opt, review, approve := pressureProjectionReview(t)
	store, err := hostpressurehistory.New(2, historyLimit)
	if err != nil {
		t.Fatal(err)
	}
	host := opt.Enrollment.HostID
	epoch := uint64(1)
	var samples, lookups int
	var lastReceipt time.Time
	roster := func(_ context.Context, got string) (enrolledmonitoring.Enrollment, uint64, error) {
		if got != host {
			t.Fatalf("noncanonical host reached roster: %q", got)
		}
		return opt.Enrollment, epoch, nil
	}
	source := func(expected uint64, value uint64) *EnrolledPressureProjection {
		t.Helper()
		s, err := NewEnrolledPressureProjectionWithHistory(opt, review, pressureProjectionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
			samples++
			lastReceipt = time.Now()
			return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: lastReceipt,
				Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &value}}, nil
		}), store, roster, expected)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := source(1, 0)
	active := first.ActiveHistoryLookup()
	h, err := New(token, capturedPressureHistoryStock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Inject one fixture-owned directory before serving. Only the fixture
	// changes its selected reader at the explicit replacement boundary.
	h.SetHostPressureHistoryLookup(func(ctx context.Context, got string) (hostpressurehistory.ActiveBinding, error) {
		lookups++
		return active(ctx, got)
	})
	get := func(path string, authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	target := historyPath + "?host=" + host
	read := func(wantSamples int) historyResponse {
		t.Helper()
		before := lookups
		w := get(target, true)
		var data historyResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &data) != nil ||
			data.Version != 1 || data.Host != host || data.Points == nil || lookups != before+2 || samples != wantSamples {
			t.Fatalf("unexpected history response/acquisition: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), opt.Observer.BootID) || strings.Contains(w.Body.String(), opt.Observer.ClientSPKISHA256) {
			t.Fatal("reader exposed raw source identity")
		}
		return data
	}
	assertPoint := func(data historyResponse, want uint64) {
		t.Helper()
		if len(data.Points) != 1 {
			t.Fatalf("expected only the current epoch receipt, got %+v", data.Points)
		}
		point := data.Points[0]
		if !point.ObservedAt.Equal(lastReceipt) || point.ObservedAt.Location() != time.UTC ||
			!point.MemoryAvailableBytes.Available || point.MemoryAvailableBytes.Value != want ||
			point.IOFullAvg10Hundredths.Available || point.HasPredecessor {
			t.Fatalf("captured UTC receipt, value, or missing-data semantics changed: %+v", point)
		}
	}

	if w := get(Path, true); w.Code != http.StatusOK || lookups != 0 || samples != 0 {
		t.Fatal("passive snapshot acquired or looked up history")
	}
	if w := get(target, false); w.Code != http.StatusUnauthorized || lookups != 0 || samples != 0 {
		t.Fatal("anonymous history request reached fixture authority")
	}
	approve()
	if _, err := first.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertPoint(read(1), 0)
	epoch = 2 // restored identical enrollment/host with a distinct authority epoch
	if w := get(target, true); w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || samples != 1 {
		t.Fatalf("old epoch answered after replacement: %d %s", w.Code, w.Body)
	}
	second := source(2, 42)
	active = second.ActiveHistoryLookup()
	if rows := read(1).Points; len(rows) != 0 {
		t.Fatal("new epoch inherited previous history")
	}
	if _, err := second.Capture(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertPoint(read(2), 42)
}
