package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const fixtureAckReadbackID = "9af2a305-ee23-8426-b0cb-efbb58f1b5c8"

type fixtureOriginalAckOperator struct {
	testGarmManager
	fixed     string
	confirmed int
}

func (f *fixtureOriginalAckOperator) originalRegistrationRecoveryID() string { return f.fixed }
func (f *fixtureOriginalAckOperator) confirmOriginalRegistrationRecovery(_ context.Context, id string) error {
	f.confirmed++
	if id != f.fixed {
		return errors.New("unexpected fixed operation")
	}
	return f.err
}

func TestOriginalAckOperatorRequiresExplicitScopedManagementAuthorization(t *testing.T) {
	h, _, read := fixture(t)
	token := strings.Repeat("c", 64)
	p := &fixtureOriginalAckOperator{fixed: fixtureAckReadbackID}
	if err := h.SetGarmManager(p, false); err != nil {
		t.Fatal(err)
	}
	post := func(method, path, authority, condition, origin, body string) *httptest.ResponseRecorder {
		var input io.Reader
		if body != "" {
			input = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, "https://127.0.0.1"+path, input)
		if authority != "" {
			r.Header.Set("Authorization", "Bearer "+authority)
		}
		if condition != "" {
			r.Header.Set("If-Match", condition)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := repositoryOriginalAckRecoveryPath
	condition := `"` + p.fixed + `"`
	if w := post("POST", path, token, condition, "", ""); w.Code != 404 || p.confirmed != 0 {
		t.Fatal("default-off action was reachable")
	}
	if h.EnableOriginalRegistrationRecovery(read) == nil {
		t.Fatal("read token enabled local confirmation")
	}
	if err := h.EnableOriginalRegistrationRecovery(token); err != nil {
		t.Fatal(err)
	}
	if h.management || h.garmWrites {
		t.Fatal("narrow registration recovery enabled broad writes")
	}
	if h.EnableManagement(strings.Repeat("d", 64)) == nil {
		t.Fatal("narrow startup allowed role credential replacement")
	}
	for _, test := range []struct {
		name, method, path, auth, match, origin, body string
		code                                          int
	}{
		{"read-only", "POST", path, read, condition, "", "", 401},
		{"wrong-method", "GET", path, token, condition, "", "", 405},
		{"cross-origin", "POST", path, token, condition, "https://outside.invalid", "", 403},
		{"omitted-precondition", "POST", path, token, "", "", "", 412},
		{"different-precondition", "POST", path, token, "wrong", "", "", 412},
		{"unscoped-query", "POST", path + "?id=wrong", token, condition, "", "", 400},
		{"body-target", "POST", path, token, condition, "", "{\"operation\":\"wrong\"}", 400},
		{"generic-garm-write", "POST", "/admin/api/v1/garm/pool", token, condition, "", "", 404},
		{"generic-policy-write", "POST", "/admin/api/v1/policy", token, condition, "", "", 404},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := post(test.method, test.path, test.auth, test.match, test.origin, test.body)
			if w.Code != test.code || p.confirmed != 0 || p.writes != 0 {
				t.Fatalf("unexpected routing result %d %s", w.Code, w.Body.String())
			}
		})
	}
	w := post("POST", path, token, condition, "https://127.0.0.1", "")
	var result map[string]any
	if w.Code != 200 || p.confirmed != 1 || p.writes != 0 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 2 ||
		result["recorded_original_ack_readback"] != true || result["activation_allowed"] != false {
		t.Fatalf("unexpected local acknowledgment route response %d %s", w.Code, w.Body.String())
	}
	p.err = errors.New("private source wire response")
	w = post("POST", path, token, condition, "", "")
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") || p.writes != 0 {
		t.Fatal("unverified source was presented as confirmation", w.Code, w.Body.String())
	}
}

type originalRecoveryReadDeadlineRecorder struct {
	*httptest.ResponseRecorder
	due     time.Time
	armed   int
	cleared int
}

func (w *originalRecoveryReadDeadlineRecorder) SetReadDeadline(due time.Time) error {
	w.due = due
	if due.IsZero() {
		w.cleared++
	} else {
		w.armed++
	}
	return nil
}

type originalRecoveryReadOnce struct {
	read func([]byte) (int, error)
}

func (b originalRecoveryReadOnce) Read(p []byte) (int, error) { return b.read(p) }
func (b originalRecoveryReadOnce) Close() error               { return nil }

func TestOriginalAckHTTP2RequiresBoundedCleanEOF(t *testing.T) {
	h, _, _ := fixture(t)
	token := strings.Repeat("c", 64)
	port := &fixtureOriginalAckOperator{fixed: fixtureAckReadbackID}
	if err := h.SetGarmManager(port, false); err != nil {
		t.Fatal(err)
	}
	if err := h.EnableOriginalRegistrationRecovery(token); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		result error
		code   int
	}{{"no clean end delivered", os.ErrDeadlineExceeded, http.StatusBadRequest},
		{"no end", nil, http.StatusBadRequest}, {"clean end", io.EOF, http.StatusOK}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://127.0.0.1"+repositoryOriginalAckRecoveryPath, nil)
			r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("If-Match", `"`+port.fixed+`"`)
			w := &originalRecoveryReadDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			prior, reads := port.confirmed, 0
			r.Body = originalRecoveryReadOnce{func(buf []byte) (int, error) {
				reads++
				if len(buf) != 1 || w.armed != 1 || w.due.IsZero() || time.Until(w.due) > 250*time.Millisecond ||
					!time.Now().Before(w.due) || port.confirmed != prior {
					t.Fatal("request body inspected without a strict read budget or after confirmation")
				}
				return 0, tc.result
			}}
			h.ServeHTTP(w, r)
			want := prior
			if tc.code == http.StatusOK {
				want++
			}
			if w.Code != tc.code || port.confirmed != want || reads != 1 || w.cleared != 1 || !w.due.IsZero() {
				t.Fatalf("wrong EOF handling: code=%d confirmations=%d reads=%d deadline=%s", w.Code, port.confirmed, reads, w.due)
			}
		})
	}
}

func TestOriginalAckAcceptsOrdinaryBodylessHTTP2Request(t *testing.T) {
	h, _, _ := fixture(t)
	token := strings.Repeat("c", 64)
	port := &fixtureOriginalAckOperator{fixed: fixtureAckReadbackID}
	if err := h.SetGarmManager(port, false); err != nil {
		t.Fatal(err)
	}
	if err := h.EnableOriginalRegistrationRecovery(token); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	r, err := http.NewRequestWithContext(t.Context(), "POST", s.URL+repositoryOriginalAckRecoveryPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("If-Match", `"`+port.fixed+`"`)
	out, err := s.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	var result map[string]any
	if out.ProtoMajor != 2 || out.StatusCode != http.StatusOK || json.NewDecoder(out.Body).Decode(&result) != nil ||
		result["recorded_original_ack_readback"] != true || result["activation_allowed"] != false {
		t.Fatalf("ordinary empty HTTP/2 request refused: %s HTTP/%d %+v", out.Status, out.ProtoMajor, result)
	}
}
