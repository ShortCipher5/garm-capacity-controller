package observerview

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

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
