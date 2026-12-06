package garmapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestManagedDemandAndOwnershipShareActualSource(t *testing.T) {
	controller := "11111111-1111-1111-1111-111111111111"
	server, trust := fixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("stock bearer escaped")
		}
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("a", 64))
		w.Header().Set(managedsource.ControllerHeader, controller)
		switch r.URL.Path {
		case "/api/v1/pools":
			json.NewEncoder(w).Encode([]any{demandPool(managedPoolID)})
		case "/api/v1/jobs":
			json.NewEncoder(w).Encode([]any{demandJob(1)})
		case "/api/v1/instances":
			w.Write([]byte("[]"))
		case "/api/v1/pools/" + managedPoolID:
			p := demandPool(managedPoolID)
			p["flavor"] = "small"
			p["image"] = "img"
			p["os_type"] = "linux"
			p["os_arch"] = "amd64"
			json.NewEncoder(w).Encode(p)
		default:
			w.WriteHeader(404)
		}
	}))
	trust.Certificates = []tls.Certificate{server.TLS.Certificates[0]}
	sum := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(sum[:])
	c, e := NewManagedDemand(server.URL, pin, controller, trust, []string{"capacity"}, []string{managedRepoID})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if c.SourceIdentity() != "" {
		t.Fatal("pre-read identity")
	}
	o, e := c.Observe(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if o.SourceIdentity() == "" || o.SourceIdentity() != c.SourceIdentity() || len(o.Jobs) != 1 {
		t.Fatal("source/demand absent")
	}
	ownership, e := stockidentity.Observe(context.Background(), stockidentity.Configuration{Endpoint: server.URL, ManagedServerKeyPin: pin, ManagedControllerID: controller, TLS: trust, Provider: "capacity", Pool: managedPoolID})
	if e != nil {
		t.Fatal(e)
	}
	if ownership.SourceIdentity() != o.SourceIdentity() || ownership.ControllerID() != controller {
		t.Fatal("mismatched source provenance")
	}
}

func TestManagedAssignmentsIncludesPoolsOutsideDemandRepository(t *testing.T) {
	var readOnly atomic.Bool
	controller := "11111111-1111-1111-1111-111111111111"
	foreignPool := "22222222-2222-2222-2222-222222222222"
	foreignRepo := "33333333-3333-3333-3333-333333333333"
	server, trust := fixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != managedsource.SiteAssignmentsPath || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected managed assignment request: %s", r.URL.Path)
			w.WriteHeader(400)
			return
		}
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("a", 64))
		w.Header().Set(managedsource.ControllerHeader, controller)
		w.Header().Set(managedsource.SiteGuardHeader, strings.Repeat("c", 64))
		w.Header().Set(managedsource.SiteEpochHeader, "1")
		if readOnly.Load() {
			w.Header().Set(managedsource.SiteCollectorHeader, "readonly-v1")
		}
		foreign := demandPool(foreignPool)
		foreign["repo_id"], foreign["enabled"] = foreignRepo, false
		_ = json.NewEncoder(w).Encode([]any{demandPool(managedPoolID), foreign})
	}))
	trust.Certificates = []tls.Certificate{server.TLS.Certificates[0]}
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	c, err := NewManagedDemand(server.URL, hex.EncodeToString(pin[:]), controller, trust, []string{"capacity"}, []string{managedRepoID})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	view, err := c.ObserveManagedAssignments(t.Context())
	if err != nil || view.Source == "" || view.Source != c.SourceIdentity() || view.Epoch != 1 || view.Guard != strings.Repeat("c", 64) || len(view.Pools) != 2 {
		t.Fatalf("managed assignment view omitted the extra pool: %#v %v", view, err)
	}
	found := false
	for _, p := range view.Pools {
		found = found || p.Pool == foreignPool && p.Owner == foreignRepo
	}
	if !found {
		t.Fatal("managed assignment view did not preserve the foreign repository")
	}
	if _, err := c.ObserveCollectorAssignments(t.Context()); err == nil {
		t.Fatal("general mutation credential accepted for the collector")
	}
	readOnly.Store(true)
	if _, err := c.ObserveCollectorAssignments(t.Context()); err != nil {
		t.Fatal("dedicated reader refused", err)
	}
}
