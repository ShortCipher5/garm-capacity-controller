package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOperatorSessionsRequireExplicitConfiguration(t *testing.T) {
	var disabled *operatorSessions
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	for _, tc := range []struct {
		s    *operatorSessions
		code int
	}{{disabled, 204}, {&operatorSessions{}, 403}} {
		w := httptest.NewRecorder()
		tc.s.Wrap(h).ServeHTTP(w, httptest.NewRequest("GET", "/admin/api/v1/overview", nil))
		if w.Code != tc.code {
			t.Fatal(w.Code)
		}
	}
}
