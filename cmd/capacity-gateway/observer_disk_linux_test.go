package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

type diskTestHeadroom struct{ boot string }

func (s diskTestHeadroom) ReadHeadroom(context.Context) (sshinventory.Headroom, error) {
	root := int64(123456)
	return sshinventory.Headroom{BootID: s.boot, ObservedAt: time.Now().UTC(), RootAvailableMiB: &root}, nil
}

type diskTestStock struct{}

func (diskTestStock) Observe(context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{}, nil
}

// Exercises real mutual TLS, challenge exchange, separate SSH boot identity,
// coordinator, and protected observer JSON. The disk peer is a synthetic
// producer; this does not certify daemon-to-descriptor custody on a live host.
func TestReviewedPoolToAuthenticatedObserver(t *testing.T) {
	var route remoteRunnerDiskRouteConfiguration
	cfg, _, calls := remoteRunnerDiskConfigurationFixtureHandler(t, func(w http.ResponseWriter, r *http.Request) { serveRemoteRunnerDiskFixture(t, route, w, r) })
	route = cfg.Routes[0]
	target := sshinventory.Config{Address: "192.0.2.1", Port: 22, User: "garm-inventory", CredentialRef: "inventory"}
	config := observerDashboardConfig{WholeHosts: map[string]sshinventory.Config{route.HostID: target}, ReviewedRunnerPools: []observerDiskRoute{{sshinventory.ReviewDigest(route.HostID, target), route}}}
	allow := func(*tls.Config) bool { return true }
	if _, e := buildObserverDisks(config, func(*tls.Config) bool { return false }); e == nil {
		t.Fatal("reused credential accepted")
	}
	bad := config
	bad.ReviewedRunnerPools = []observerDiskRoute{{strings.Repeat("a", 64), route}}
	if _, e := buildObserverDisks(bad, allow); e == nil {
		t.Fatal("wrong SSH target binding accepted")
	}
	bad.ReviewedRunnerPools = append(config.ReviewedRunnerPools, config.ReviewedRunnerPools[0])
	if _, e := buildObserverDisks(bad, allow); e == nil {
		t.Fatal("duplicate whole-host binding accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("startup performed network read")
	}
	pools, e := buildObserverDisks(config, allow)
	if e != nil {
		t.Fatal(e)
	}
	const token = "00000000000000000000000000000000000000000000000000000000000000aa"
	for _, match := range []bool{false, true} {
		boot := route.Scope.BootID
		if !match {
			boot = "aaaa1111-1111-4111-8111-111111111111"
		}
		cache, e := observerview.NewReviewedHeadroomCache(map[string]observerview.HeadroomSource{route.HostID: diskTestHeadroom{boot}}, pools)
		if e != nil {
			t.Fatal(e)
		}
		h, e := observerview.New(token, diskTestStock{}, nil)
		if e != nil {
			t.Fatal(e)
		}
		h.SetHeadroomCache(cache)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); cache.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		read := func() observerview.HeadroomRow {
			r := httptest.NewRequest("GET", observerview.Path, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatal(w.Code)
			}
			w = httptest.NewRecorder()
			r.Header.Set("Authorization", "Bearer "+token)
			h.ServeHTTP(w, r)
			var view observerview.Snapshot
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil || len(view.WholeHosts) != 1 {
				t.Fatalf("bad observer response: %d", w.Code)
			}
			if strings.Contains(w.Body.String(), boot) {
				t.Fatal("private boot identity leaked")
			}
			return view.WholeHosts[0]
		}
		row := read()
		for deadline := time.Now().Add(5 * time.Second); row.Status == "pending" && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
			row = read()
		}
		if row.Status != "partial" || row.Sample.RootAvailableMiB == nil || *row.Sample.RootAvailableMiB != 123456 {
			t.Fatal("lost independent OS root observation", row)
		}
		if match {
			if row.RunnerStorageStatus != "observed" || row.RunnerPool == nil || row.RunnerPool.Name != route.Scope.StoragePool || row.RunnerPool.AvailableBytes != "0" || row.RunnerPool.TotalBytes != "8192" || calls.Load() != 1 {
				t.Fatal("missing exact, eligible, zero-free pool", row)
			}
		} else if row.RunnerStorageStatus != "unavailable" || row.RunnerPool != nil || calls.Load() != 0 {
			t.Fatal("misattributed pool across boot", row)
		}
		cancel()
		<-done
	}
}
