//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
)

func TestFleetDemandRefreshPreservesHostScope(t *testing.T) {
	const repo = "22222222-2222-4222-8222-222222222222"
	cfg := garmConfig("88888888-8888-4888-8888-888888888888", true)
	c := cfg.DemandGarm
	a := c.GitHub.Repositories[0]
	c.Providers = []string{"primary"}
	c.RepositoryIDs = []string{a.GarmID}
	c.AdditionalDemandFile = filepath.Join(t.TempDir(), "additional.json")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/team/new/actions/jobs/99":
			fmt.Fprint(w, `{"id":99,"run_id":109,"status":"queued","labels":[]}`)
		case "/repos/team/new/actions/runs/109":
			fmt.Fprint(w, `{"id":109,"workflow_id":55,"repository":{"id":202}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trust := &tls.Config{RootCAs: roots, Certificates: server.TLS.Certificates}
	client, extend, err := demandrepair.NewFleetJobGitHub(server.URL, c.GitHub.Authority, "fixture", func(context.Context, string) (string, error) { return "fixture", nil }, trust, []demandrepair.Repository{{GarmID: a.GarmID, Host: c.GitHub.Authority, Owner: a.Owner, Name: a.Name}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	reader, err := garmapi.NewManagedDemand(server.URL, strings.Repeat("1", 64), repo, trust, c.Providers, c.RepositoryIDs)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	f := fleetDemand{config: c, reader: reader, extend: extend, GarmDemandSource: laneprovision.GarmDemandSource{NumericByGarmRepo: map[string]int64{a.GarmID: 101}}}
	write := func(raw string) {
		if err := os.WriteFile(c.AdditionalDemandFile, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	valid := `{"providers":["second"],"repositories":[{"garm_id":"` + repo + `","github_id":202,"owner":"team","name":"new"}]}`
	write(valid)
	added, err := f.current()
	if err != nil {
		t.Fatal(err)
	}
	id, err := added.Definitions(t.Context(), repo, 99)
	if err != nil || id != 55 || added.NumericByGarmRepo[repo] != 202 || f.NumericByGarmRepo[repo] != 0 || len(cfg.Lane.AllowedRepositories[c.GroupID]) != 1 {
		t.Fatal("unexpected workflow scope", id, err)
	}
	for _, bad := range []string{strings.Replace(valid, "202", "101", 1), strings.Replace(valid, "team", "../other", 1), strings.Replace(valid, repo, a.GarmID, 1), strings.Replace(valid, "second", "primary", 1)} {
		write(bad)
		if _, err := f.current(); err == nil {
			t.Fatal("invalid expansion accepted")
		}
	}
	write(`{"providers":[],"repositories":[]}`)
	current, err := f.current()
	if err != nil || current.NumericByGarmRepo[repo] != 0 || added.NumericByGarmRepo[repo] != 202 {
		t.Fatal("observation scope leaked between polls", err)
	}
}
