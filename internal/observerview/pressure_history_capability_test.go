package observerview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

func TestObserverHistoryCapabilityRequiresAuthAndSource(t *testing.T) {
	const token = "00000000000000000000000000000000000000000000000000000000000000aa"
	h, err := New(token, stockFunc(func(context.Context) (garmapi.DemandObservation, error) {
		return garmapi.DemandObservation{}, errors.New("not available")
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func(authorized bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, Path, nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	check := func(w *httptest.ResponseRecorder, suffix string) {
		t.Helper()
		var body struct {
			Observed json.RawMessage `json:"observed_at"`
		}
		if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Observed) == 0 {
			t.Fatalf("unexpected snapshot: %d %s", w.Code, w.Body)
		}
		want := `{"mode":"observation_only","observed_at":` + string(body.Observed) + `,"hosts":[]` + suffix + "}\n"
		if got := w.Body.String(); got != want {
			t.Fatalf("unexpected snapshot bytes: got %q want %q", got, want)
		}
	}
	check(request(true), "")
	h.SetHostPressureHistoryLookup(func(context.Context, string) (hostpressurehistory.ActiveBinding, error) {
		t.Fatal("snapshot polled the history source")
		return hostpressurehistory.ActiveBinding{}, nil
	})
	if w := request(false); w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
		t.Fatalf("unauthenticated request exposed capability: %d %s", w.Code, w.Body)
	}
	check(request(true), `,"host_pressure_history":{"version":1}`)
}
