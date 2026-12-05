package observerview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

func TestPressureHistorySharesObserverAuthorization(t *testing.T) {
	const token = "fixture-admin-token"
	h := &Handler{token: sha256.Sum256([]byte(token)), busy: make(chan struct{}, 1)}
	request := func(target, auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	target := historyPath + "?host=netcup"
	if w := request(target, "Bearer "+token); w.Code != http.StatusNotFound {
		t.Fatalf("default route should be absent: %d", w.Code)
	}
	calls := 0
	h.SetHostPressureHistoryLookup(func(_ context.Context, host string) (hostpressurehistory.ActiveBinding, error) {
		calls++
		if host != "netcup" {
			t.Fatalf("host changed before authoritative lookup: %q", host)
		}
		return hostpressurehistory.ActiveBinding{}, errors.New("private enrollment details")
	})
	for _, tc := range []struct {
		target, auth string
		want         int
	}{
		{target, "", http.StatusUnauthorized},
		{target, "Bearer wrong", http.StatusUnauthorized},
		{historyPath, "Bearer " + token, http.StatusBadRequest},
		{target + "&host=other", "Bearer " + token, http.StatusBadRequest},
		{historyPath + "?host=%6eetcup", "Bearer " + token, http.StatusBadRequest},
		{Path, "", http.StatusUnauthorized},
	} {
		if w := request(tc.target, tc.auth); w.Code != tc.want || calls != 0 {
			t.Fatalf("request %q: status %d, calls %d; want %d and no lookup", tc.target, w.Code, calls, tc.want)
		}
	}
	if w := request(target, "Bearer "+token); w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || calls != 1 {
		t.Fatalf("lookup refusal exposed details or did not run: status %d, calls %d", w.Code, calls)
	}
}

type historyFixtureAuthority struct{}

func (historyFixtureAuthority) Current(context.Context, string) (enrolledmonitoring.Review, error) {
	return enrolledmonitoring.Review{}, errors.New("history reads must not sample")
}

type historyFixtureSampler struct{}

func (historyFixtureSampler) ReadEnrolledSample(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{}, errors.New("history reads must not sample")
}

func TestPressureHistoryDTOAndCancellation(t *testing.T) {
	const token = "fixture-admin-token"
	digest := func(s string) string { return strings.Repeat(s, 64) }
	e := enrolledmonitoring.Enrollment{HostID: "netcup", ReviewID: "review-only-id", ReviewRevision: digest("1"),
		ConnectionID: "ssh-only-id", ConnectionRevision: 1, OriginSHA256: digest("2"), ScopeSHA256: digest("3"),
		DaemonSPKISHA256: digest("4"), IncusClientSPKISHA256: digest("5")}
	o := enrolledmonitoring.Observer{Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
		ServerSPKISHA256: digest("6"), ClientSPKISHA256: digest("7"), BootID: "01000000-0000-0000-0000-000000000000"}
	history, err := hostpressurehistory.New(1, historyLimit)
	if err != nil {
		t.Fatal(err)
	}
	recorder, err := hostpressurehistory.NewRecorder(history, enrolledmonitoring.OptIn{Enabled: true, Enrollment: e, Observer: o},
		historyFixtureAuthority{}, historyFixtureSampler{})
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the fixed scope identity for the fixture without bypassing the
	// recorder constructor or making its private identity part of the API.
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256(append([]byte("garm/host-pressure-history/enrollment/v1\x00"), raw...))
	scope := hostpressurehistory.Scope{Host: e.HostID, Enrollment: hex.EncodeToString(key[:])}
	at := time.Now().UTC().Truncate(time.Millisecond).Add(-2 * time.Minute)
	for _, row := range []hostpressurehistory.Observation{
		{BootID: o.BootID, ObservedAt: at, MemoryAvailableBytes: hostpressurehistory.Measurement{Available: true}},
		{BootID: "02000000-0000-0000-0000-000000000000", ObservedAt: at.Add(2 * time.Minute)},
	} {
		if err := history.Record(scope, row); err != nil {
			t.Fatal(err)
		}
	}

	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		h := &Handler{token: sha256.Sum256([]byte(token)), busy: make(chan struct{}, 1)}
		calls := 0
		h.SetHostPressureHistoryLookup(func(ctx context.Context, _ string) (hostpressurehistory.ActiveBinding, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("lookup did not receive a cooperative request deadline")
			}
			if canceled && calls == 2 {
				cancel()
			}
			return hostpressurehistory.ActiveBinding{Scope: scope, Generation: 9, Recorder: recorder}, nil
		})
		r := httptest.NewRequest(http.MethodGet, historyPath+"?host=netcup", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cancel()
		if calls != 2 {
			t.Fatalf("want two authority lookups, got %d", calls)
		}
		if canceled {
			if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
				t.Fatalf("canceled lookup disclosed history: %d %q", w.Code, w.Body.String())
			}
			continue
		}
		var out historyResponse
		body := w.Body.String()
		for _, secret := range []string{o.BootID, "02000000-0000-0000-0000-000000000000", scope.Enrollment, e.ReviewID, e.ConnectionID, o.ServerSPKISHA256} {
			if strings.Contains(body, secret) {
				t.Fatal("raw scope identity escaped the history DTO")
			}
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); w.Code != http.StatusOK || err != nil {
			t.Fatalf("invalid history DTO: status=%d error=%v", w.Code, err)
		}
		if out.Version != 1 || out.Host != e.HostID || len(out.Points) != 2 ||
			!out.Points[0].ObservedAt.Equal(at) || out.Points[0].HasPredecessor ||
			out.Points[0].MemoryAvailableBytes != (historyMeasurement{Available: true}) ||
			!out.Points[1].HasPredecessor || !out.Points[1].BootChanged || !out.Points[1].ReceiptGap {
			t.Fatalf("unexpected history DTO: %+v", out)
		}
	}
}
