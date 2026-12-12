package managedread

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const addedRepo = "55555555-5555-4555-8555-555555555555"
const addedPool = `{"id":"` + foreignID + `","provider_name":"extra","repo_id":"` + addedRepo + `","secret":"hidden"}`

type fleetSource struct {
	sourceFixture
	mutate func()
}

func (s *fleetSource) Pool(ctx context.Context, id string) ([]byte, error) {
	if id != foreignID {
		return s.sourceFixture.Pool(ctx, id)
	}
	if s.mutate != nil {
		s.mutate()
	}
	return s.read(addedPool)
}
func (s *fleetSource) Pools(context.Context) ([]byte, error) {
	return s.read(`[` + addedPool + `,{"id":"a","provider_name":"extra","repo_id":"` + repoID + `"},{"id":"b","provider_name":"owned","repo_id":"` + addedRepo + `"},{"id":"c","provider_name":"extra","repo_id":"` + addedRepo + `"}]`)
}
func (s *fleetSource) Jobs(context.Context) ([]byte, error) {
	return s.read(`[{"repo_id":"` + addedRepo + `","workflow_job_id":1,"secret":"hidden"}]`)
}
func (s *fleetSource) Instances(context.Context) ([]byte, error) {
	return s.read(`[{"pool_id":"unknown","provider_name":"extra","secret":"hidden"}]`)
}

func TestProtectedFleetReadAdditions(t *testing.T) {
	_, client, _, _ := tlsFixture(t)
	leaf, _ := x509.ParseCertificate(client.Certificate[0])
	s := &fleetSource{}
	h, err := New(s, fingerprint(leaf.Raw), []string{"owned"}, []string{poolID}, []string{repoID})
	if err != nil {
		t.Fatal(err)
	}
	h.additionalScopesFile = filepath.Join(t.TempDir(), "scopes")
	update := func(raw string) {
		t.Helper()
		if err := os.WriteFile(h.additionalScopesFile, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(resource string, code int) string {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/v1/"+resource, nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != code || strings.Contains(w.Body.String(), "hidden") {
			t.Fatalf("%s got %d %s", resource, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	update("[]")
	get("pools/"+foreignID, 404)
	for _, p := range []string{"pools", "jobs", "instances"} {
		if get(p, 200) != "[]" {
			t.Fatal("disclosed before approval")
		}
	}
	approve := `[{"pool_id":"` + foreignID + `","repository_id":"` + addedRepo + `","provider_name":"extra"}]`
	update(approve)
	exact := get("pools/"+foreignID, 200)
	if !strings.Contains(exact, addedRepo) || get("pools", 200) != "["+exact+"]" || !strings.Contains(get("jobs", 200), addedRepo) || !strings.Contains(get("instances", 200), "unknown") {
		t.Fatal("incorrect demand or incomplete inventory")
	}
	update(strings.Replace(approve, addedRepo, repoID, 1))
	get("pools/"+foreignID, 503)
	update(approve)
	s.mutate = func() { update("[]") }
	get("pools/"+foreignID, 503)
	get("pools/"+foreignID, 404)
	update("invalid")
	get("instances", 503)
	get("pools/"+poolID, 200)
}
