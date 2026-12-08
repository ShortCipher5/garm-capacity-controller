//go:build linux

package observerview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

const pressureHandlerTestToken = "00000000000000000000000000000000000000000000000000000000000000ad"

func pressureHandlerRequest(h *Handler, method, target, token string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, target, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	h.ServeHTTP(w, r)
	return w
}

func TestPressureHandlerIsOptionalAndRetainsAuthBoundary(t *testing.T) {
	f, review := newPressurePollFixture(t, false)
	var stockCalls atomic.Int32
	h, err := New(pressureHandlerTestToken, stockFunc(func(context.Context) (garmapi.DemandObservation, error) {
		stockCalls.Add(1)
		return garmapi.DemandObservation{}, nil
	}), nil)
	if err != nil {
		t.Fatal(err)
	}

	checkAbsent := func() {
		t.Helper()
		w := pressureHandlerRequest(h, http.MethodGet, Path, pressureHandlerTestToken)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "host_pressure") {
			t.Fatal("pressure changed the default observation wire")
		}
	}
	checkAbsent()
	h.SetPressureDashboard(&PressureDashboard{})
	checkAbsent()

	d, err := NewPressureDashboard([]string{"reviewed"}, map[string]*EnrolledPressureProjection{"reviewed": f.p.source})
	if err != nil {
		t.Fatal(err)
	}
	h.SetPressureDashboard(d)
	before := stockCalls.Load()
	for _, r := range []struct {
		method string
		target string
		token  string
		status int
	}{
		{http.MethodGet, Path, "", http.StatusUnauthorized},
		{http.MethodGet, Path, "wrong-token", http.StatusUnauthorized},
		{http.MethodPost, Path, pressureHandlerTestToken, http.StatusMethodNotAllowed},
		{http.MethodGet, Path + "?host=reviewed", pressureHandlerTestToken, http.StatusNotFound},
		{http.MethodGet, "/admin/", "", http.StatusOK},
	} {
		w := pressureHandlerRequest(h, r.method, r.target, r.token)
		if w.Code != r.status || strings.Contains(w.Body.String(), "memoryAvailableBytes") ||
			stockCalls.Load() != before || f.calls.Load() != 1 {
			t.Fatal("non-observer request reached an observation source or was given pressure data")
		}
	}

	for _, auth := range [][]string{
		{"Bearer " + pressureHandlerTestToken, "Bearer " + pressureHandlerTestToken},
		{"Bearer " + pressureHandlerTestToken, "Bearer unrelated-role-token"},
		{"Bearer unrelated-role-token", "Bearer " + pressureHandlerTestToken},
	} {
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		for _, value := range auth {
			req.Header.Add("Authorization", value)
		}
		denied := httptest.NewRecorder()
		h.ServeHTTP(denied, req)
		if denied.Code != http.StatusUnauthorized || denied.Body.Len() != 0 ||
			stockCalls.Load() != before || f.calls.Load() != 1 {
			t.Fatal("ambiguous Authorization was not refused before observation")
		}
	}

	w := pressureHandlerRequest(h, http.MethodGet, Path, pressureHandlerTestToken)
	assertPressureHandlerWireAllowlist(t, w)
	rows := decodePressureHandlerRows(t, w, http.StatusOK)
	if rows[0].Host != "reviewed" || rows[0].Status != "current" || rows[0].SampleExpiresAt == nil {
		t.Fatal("did not project the reviewed host sample through the authenticated response")
	}
	n, ok := rows[0].Readings["memoryAvailableBytes"]
	if n != 0 || !ok || f.calls.Load() != 1 || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(w.Body.String(), f.p.source.config.Observer.ClientSPKISHA256) ||
		strings.Contains(w.Body.String(), f.p.source.config.Observer.BootID) {
		t.Fatal("measured zero lost, pressure was polled, or private provenance was exposed")
	}

	review.Withdraw()
	w = pressureHandlerRequest(h, http.MethodGet, Path, pressureHandlerTestToken)
	if v := decodePressureHandlerRows(t, w, http.StatusOK)[0]; v.Status != "unavailable" || v.Readings != nil || v.SampleExpiresAt != nil {
		t.Fatal("previous authenticated response kept withdrawn readings")
	}
	h.SetPressureDashboard(nil)
	checkAbsent()
}

func assertPressureHandlerWireAllowlist(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var wire struct {
		HostPressure []map[string]json.RawMessage `json:"host_pressure"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &wire); err != nil || len(wire.HostPressure) != 1 {
		t.Fatalf("expected one wire pressure row: %v", err)
	}
	row := wire.HostPressure[0]
	want := []string{"host", "status", "last_observed_at", "sample_expires_at", "sample_remaining_ms", "readings"}
	if len(row) != len(want) {
		t.Fatalf("pressure row has %d fields, want %d", len(row), len(want))
	}
	for _, key := range want {
		if _, ok := row[key]; !ok {
			t.Fatalf("missing allowlisted pressure row field %q", key)
		}
	}
	var readings map[string]json.RawMessage
	if err := json.Unmarshal(row["readings"], &readings); err != nil || len(readings) != 1 {
		t.Fatalf("expected only the measured reading in the response: %v", err)
	}
	if _, ok := readings["memoryAvailableBytes"]; !ok {
		t.Fatal("response did not contain its sole approved measurement")
	}
}

func TestPressureHandlerChecksExpiryAfterExistingSourceWork(t *testing.T) {
	f, _ := newPressurePollFixture(t, false)
	h, err := New(pressureHandlerTestToken, stockFunc(func(context.Context) (garmapi.DemandObservation, error) {
		f.p.mu.Lock()
		f.p.held.lease.localEnd = time.Now()
		f.p.mu.Unlock()
		return garmapi.DemandObservation{}, errors.New("synthetic stock unavailable")
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewPressureDashboard([]string{"reviewed"}, map[string]*EnrolledPressureProjection{"reviewed": f.p.source})
	if err != nil {
		t.Fatal(err)
	}
	h.SetPressureDashboard(d)
	w := pressureHandlerRequest(h, http.MethodGet, Path, pressureHandlerTestToken)
	if v := decodePressureHandlerRows(t, w, http.StatusServiceUnavailable)[0]; v.Status != "stale" ||
		v.Readings != nil || v.SampleExpiresAt != nil || f.calls.Load() != 1 {
		t.Fatal("readings outlived the elapsed lease while existing stock observations ran")
	}
}

func decodePressureHandlerRows(t *testing.T, w *httptest.ResponseRecorder, code int) []HostPressureRow {
	t.Helper()
	var body struct {
		Snapshot
		HostPressure []HostPressureRow `json:"host_pressure"`
	}
	if w.Code != code || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Mode != "observation_only" ||
		body.Hosts == nil || len(body.HostPressure) != 1 {
		t.Fatal("invalid pressure-enabled observation response")
	}
	return body.HostPressure
}
