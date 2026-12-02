//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

// Even a real verified owner-role TLS session cannot create committed STOP
// evidence. This test uses only a cert exchange; no transport route serves proof.
func TestObservedOwnerOfflineBinderRefusesMissingCommittedStop(t *testing.T) {
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "admission.db"), admission.Config{
		Global:            admission.Resources{CPU: 1000, RAM: 1024, Disk: 1024, Runners: 1},
		MaxObservationAge: time.Minute,
		Hosts:             map[string]admission.Host{"fixture": {Mode: "enabled", ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{"fixture": {Hosts: []string{"fixture"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	auth := make(chan *tls.ConnectionState, 1)
	server, _, owner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth <- r.TLS
		w.WriteHeader(http.StatusNoContent)
	}))
	transport := &http.Transport{TLSClientConfig: owner}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	state := <-auth
	if state == nil || len(state.VerifiedChains) == 0 {
		t.Fatal("test did not observe verified TLS")
	}

	f := fixtureObservedLifecycle()
	f.lifecycle.ops.confirmed = bindObservedStopConfirmation(store, state)
	if err := f.lifecycle.requestObservedStop(context.Background(), f.intent); err != nil {
		t.Fatal(err)
	}
	if err := f.lifecycle.finishObservedLifecycle(context.Background()); err == nil || f.sent != 1 || f.consumed != 0 || f.delivered != 0 || f.revoked != 1 {
		t.Fatalf("missing committed proof bypassed: err=%v sends=%d takes=%d delivered=%d revokes=%d", err, f.sent, f.consumed, f.delivered, f.revoked)
	}
	if err := f.lifecycle.finishObservedLifecycle(context.Background()); err == nil || f.sent != 1 {
		t.Fatal("missing proof reopened STOP")
	}
}
