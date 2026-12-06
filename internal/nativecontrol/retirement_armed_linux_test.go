//go:build linux

package nativecontrol

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestRetirementArmedLegacyOwnerAndMalformedRequestsRefused(t *testing.T) {
	o := &executionOwner{}
	for _, tc := range []struct {
		method, path, challenge string
		want                    int
	}{
		{http.MethodGet, retirementArmedPath, strings.Repeat("1", 64), http.StatusServiceUnavailable},
		{http.MethodGet, retirementArmedPath, strings.Repeat("0", 64), http.StatusBadRequest},
		{http.MethodGet, retirementArmedPath + "?x=1", strings.Repeat("1", 64), http.StatusBadRequest},
		{http.MethodPost, retirementArmedPath, strings.Repeat("1", 64), http.StatusBadRequest},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set(nativeidentity.OwnerEpochChallengeHeader, tc.challenge)
		w := httptest.NewRecorder()
		if !o.serveRetirementArmed(w, r) || w.Code != tc.want {
			t.Fatalf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

func TestRetirementArmedConfigurationPins(t *testing.T) {
	d := func(s string) string { return strings.Repeat(s, 64) }
	ex := RetirementArmedExpectation{Binding: writeranchor.Binding{Authority: d("1"), Scope: d("2"), Lineage: d("3")},
		OwnerSPKISHA256: d("4"), CustodianSPKISHA256: d("5"), CustodianEndpoint: "https://127.0.0.1:8443"}
	if !ex.valid(d("2")) || ex.valid(d("6")) {
		t.Fatal("scope pins not checked")
	}
	sameKey := ex
	sameKey.CustodianSPKISHA256 = sameKey.OwnerSPKISHA256
	if sameKey.valid(d("2")) {
		t.Fatal("accepted shared credentials")
	}
	for _, endpoint := range []string{"http://localhost", "https://localhost/?", "https://localhost/path", "https://u@localhost", "https://localhost/#x"} {
		if _, ok := retirementArmedEndpoint(endpoint); ok {
			t.Fatalf("accepted inappropriate endpoint: %q", endpoint)
		}
	}
}
