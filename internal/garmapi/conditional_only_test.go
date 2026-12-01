package garmapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type strictPoolRoundTrip func(*http.Request) (*http.Response, error)

func (f strictPoolRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConditionalSettingsOnceNeverOffersTransportBodyReplay(t *testing.T) {
	var called int
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c, err := NewConditionalManagement(ManagementConfig{
		Endpoint: server.URL, Token: "loopback-fixture-token", Trust: &tls.Config{RootCAs: roots},
		Providers: []string{"capacity"}, PoolIDs: []string{managedPoolID}, RepositoryIDs: []string{managedRepoID},
		ExperimentalConditionalSettings: true, AllowWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.client.http.Transport = strictPoolRoundTrip(func(r *http.Request) (*http.Response, error) {
		called++
		if r.Method != http.MethodPatch || r.GetBody != nil || !r.Close || r.Body == nil || r.ContentLength <= 0 ||
			r.Header.Get("Idempotency-Key") != "fixed-request-id" || r.Header.Get("If-Match") != "\"1:0\"" {
			t.Fatalf("strict request is not a one-attempt write: %+v", r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"priority":3}` {
			t.Fatalf("incorrect request body: %s %v", body, err)
		}
		_ = r.Body.Close()
		return nil, io.ErrUnexpectedEOF
	})
	ref := EntityRef{Kind: EntityKindRepository, ID: managedRepoID}
	priority := uint64(3)
	if _, err := c.PatchConditionalSettingsOnce(context.Background(), ref, managedPoolID, "\"1:0\"", "fixed-request-id", PoolSettingsPatch{Priority: &priority}); !errors.Is(err, ErrManagementOutcomeUnknown) {
		t.Fatalf("possible send must remain unknown: %v", err)
	}
	if called != 1 {
		t.Fatalf("unexpected transport attempts: %d", called)
	}
}
