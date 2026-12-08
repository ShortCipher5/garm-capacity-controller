package demandobserver

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestRepositoryIdentityPinUsesOneExistingAppReadScope(t *testing.T) {
	const (
		locator = "11111111-1111-4111-8111-111111111111"
		good    = `{"id":9007199254740993,"name":"repo","full_name":"team/repo","owner":{"id":99,"login":"team"},"ignored":true}`
	)
	dir := t.TempDir()
	var calls atomic.Int32
	var body atomic.Value
	var redirect atomic.Bool
	body.Store(good)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/repos/team/repo" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-existing-app" {
			t.Errorf("scope expanded: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(503)
			return
		}
		if redirect.Load() {
			w.Header().Set("Location", "/repos/another/scope")
			w.WriteHeader(301)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()
	ca, key := filepath.Join(dir, "ca"), filepath.Join(dir, "app")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("fixture-existing-app"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Enabled: true, GitHubEndpoint: server.URL, GitHubAuthority: "github.example", GitHubTokenFile: key, GitHubCAFile: ca,
		InitialFrom: time.Now().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 90, CheckpointPath: filepath.Join(dir, "unused"),
		Repositories: []demandrepair.Repository{{GarmID: locator, Host: "github.example", Owner: "team", Name: "repo"}}}
	pin := RepositoryIdentityPin{GarmID: locator, GitHubID: 9007199254740993, Slug: "team/repo"}
	wrong := pin
	wrong.Slug = "team/somewhere"
	if source, err := NewRepositoryIdentityReader(cfg, wrong); source != nil || !errors.Is(err, ErrObserver) || calls.Load() != 0 {
		t.Fatal("unconfigured slug escaped constructor", err)
	}
	source, err := NewRepositoryIdentityReader(cfg, pin)
	if err != nil || calls.Load() != 0 {
		t.Fatal("reader polled at startup", err)
	}
	defer source.Close()
	now := time.Now()
	got, err := source.Review(t.Context())
	if err != nil || calls.Load() != 1 || got.ID != pin.GitHubID || got.OwnerID != 99 || got.Owner != "team" || got.Name != "repo" ||
		got.Host != "github.example" || len(got.SourceID) != 64 || got.ObservedAt.Before(now) || got.ObservedAt.After(time.Now()) {
		t.Fatalf("exact identity missing: %+v %v", got, err)
	}
	for _, bad := range []string{
		strings.Replace(good, "9007199254740993", "9007199254740994", 1),
		strings.Replace(good, "team/repo", "team/other", 1),
		strings.Replace(good, `"login":"team"`, `"login":"other"`, 1),
		strings.Replace(good, `"id":9007199254740993`, `"id":1,"ID":9007199254740993`, 1),
		strings.Replace(good, `"login":"team"`, `"Login":"team"`, 1),
		strings.Replace(good, `"id":99`, `"id":null`, 1),
	} {
		body.Store(bad)
		if got, err := source.Review(t.Context()); got != (demandrepair.RepositoryIdentity{}) || !errors.Is(err, ErrObserver) {
			t.Fatalf("ambiguous identity accepted: %+v %v", got, err)
		}
	}
	redirect.Store(true)
	before := calls.Load()
	if _, err := source.Review(t.Context()); !errors.Is(err, ErrObserver) || calls.Load() != before+1 {
		t.Fatal("redirect was followed or accepted", err)
	}
	source.Close()
	before = calls.Load()
	if _, err := source.Review(t.Context()); !errors.Is(err, ErrObserver) || calls.Load() != before {
		t.Fatal("closed reader performed a new request", err)
	}
}
