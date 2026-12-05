//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestObserveCapDenialCLIProjectsOnlyMatchedScopedRead(t *testing.T) {
	pki := newCLITestPKI(t)
	_, serverTLS, serverPin := pki.mintFiles(t, "capture-writer", false)
	allocatorFiles, _, allocatorPin := pki.mintFiles(t, "capture-allocator", true)
	operatorFiles, _, _ := pki.mintFiles(t, "capture-operator", true)
	const group = "fixture-cap-one"
	key := strings.Repeat("d", 64)
	lineage := strings.Repeat("3", 64)
	req := tier1writer.ObserveCapDenialRequest{
		ExpectedChargedRunner: key, DecisionAuditSequence: 17, ExpectedPolicyRevision: 4,
		CandidateSpec: admission.BrokerGrantSpec{
			Authority: admission.StockProviderAuthority{Controller: "fixture-controller", PoolID: "fixture-pool-b", ProviderName: "fixture-provider", ClientFingerprint: strings.Repeat("e", 64)},
			Host:      "fixture-private-host", HostBindingSequence: 3, Resources: admission.Resources{CPU: 1000, RAM: 2048, Disk: 1024, Runners: 1},
		},
	}
	observed := time.Date(2026, 12, 5, 0, 8, 45, 0, time.UTC)
	var mode atomic.Int32
	var posted atomic.Int32
	remote := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != tier1writer.RouteObserveCapDenial {
			t.Error("exporter attempted an unrelated request")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 ||
			len(r.TLS.PeerCertificates) == 0 || tier1writer.LeafFingerprint(r.TLS.PeerCertificates[0]) != allocatorPin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		actual, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		wireReq := req
		wireReq.ExpectedLineageID = lineage
		want, _ := json.Marshal(wireReq)
		if err != nil || !bytes.Equal(actual, want) || r.Header.Get("Content-Type") != "application/json" {
			t.Error("exporter changed the approved request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		obs := admission.SharedGroupCapReadOnlyObservation{
			ObservationKind: admission.SharedGroupCapReadOnlyObservationKind,
			ReadOnly:        true, AuditSequence: 17, MatchesDecisionSequence: true, PolicyRevision: 4, GroupID: group,
			RequestedRunners: 1, GroupRunnerLimit: 1, ChargedGroupRunners: 1,
			ChargedGlobalRunners: 4, ChargedHostRunners: 2, ChargedPoolRunners: 1,
			ObservedAt: observed, OccupyingRunnerBound: true,
			OccupyingRunner: admission.BrokerGrantDenialChargedRunner{
				RequestKey: key, GroupID: group, Host: "fixture-private-host-a", Pool: "fixture-private-pool-a",
				ChargedRunners: 1, GroupRunners: 1, ObservedAt: observed,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 1:
			obs.AuditSequence++
			obs.MatchesDecisionSequence = false
		case 2:
			obs.OccupyingRunner.RequestKey = strings.Repeat("f", 64)
		case 3:
			obs.GroupID = "other-group"
		case 4:
			_ = json.NewEncoder(w).Encode(tier1writer.ObserveCapDenialResponse{LineageID: lineage})
			return
		case 5:
			_, _ = w.Write([]byte(`{"denied":true,"denied":false,"observation":{}}` + "\n"))
			return
		case 6:
			_, _ = fmt.Fprint(w, strings.Repeat(" ", (16<<10)+1))
			return
		case 7:
			obs.PolicyRevision++
		case 8:
			_ = json.NewEncoder(w).Encode(tier1writer.ObserveCapDenialResponse{Denied: true, Observation: obs})
			return
		}
		_ = json.NewEncoder(w).Encode(tier1writer.ObserveCapDenialResponse{Denied: true, Observation: obs, LineageID: lineage})
	}))
	remote.Config.ErrorLog = log.New(io.Discard, "", 0)
	remote.TLS = serverTLS.Clone()
	remote.TLS.ClientCAs = pki.roots.Clone()
	remote.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	remote.TLS.MinVersion = tls.VersionTLS13
	remote.StartTLS()
	defer remote.Close()

	dir := t.TempDir()
	dump := func(name string, in any) string {
		t.Helper()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	args := func(name, pin string, creds capDenialAllocatorConfig, input tier1writer.ObserveCapDenialRequest) []string {
		creds.Endpoint, creds.ServerLeafFingerprint, creds.ExpectedLineageID = remote.URL, pin, lineage
		return []string{"observe-cap-denial", "--config", dump(name+"-config", creds), "--request", dump(name+"-request", input), "--expected-group", group}
	}
	invoke := func(args []string) (string, error) {
		var out bytes.Buffer
		err := run(context.Background(), args, &out, io.Discard)
		return out.String(), err
	}
	valid := args("review", serverPin, capDenialAllocatorConfig{TLS: allocatorFiles}, req)
	for _, trial := range []struct {
		name   string
		mode   int32
		status string
	}{
		{"exact", 0, "observed"},
		{"different sequence", 1, "not_observed"},
		{"different original A", 2, "not_observed"},
		{"different group", 3, "not_observed"},
		{"slot became free", 4, "not_observed"},
		{"duplicate response field", 5, ""},
		{"oversize response", 6, ""},
		{"different policy", 7, "not_observed"},
		{"missing positive lineage echo", 8, ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			mode.Store(trial.mode)
			before := posted.Load()
			raw, err := invoke(valid)
			if posted.Load() != before+1 {
				t.Fatal("expected exactly one denial read")
			}
			if trial.status == "" {
				if !errors.Is(err, tier1writer.ErrUnavailable) || raw != "" {
					t.Fatalf("malformed reply exported data: %v %q", err, raw)
				}
				return
			}
			var out tier1writer.CapDenialCapture
			if err != nil || json.Unmarshal([]byte(raw), &out) != nil ||
				out.Schema != tier1writer.CapDenialCaptureVersion || out.Result != trial.status ||
				out.ExpectedGroupID != group || out.ExpectedPolicyRevision != 4 || out.DecisionAuditSequence != 17 ||
				(out.Observation != nil) != (trial.status == "observed") ||
				len(out.LineageSHA256) != 64 || strings.Contains(raw, lineage) || strings.Contains(raw, key) || strings.Contains(raw, "fixture-private") || strings.Contains(raw, "fingerprint") {
				t.Fatalf("unexpected or sensitive diagnostic: %v %s", err, raw)
			}
			if obs := out.Observation; obs != nil && (!obs.ReadOnly || !obs.ObservedAt.Equal(observed) ||
				obs.GroupRunnerLimit != 1 || obs.ChargedGroupRunners != 1 || obs.AuditSequence != 17 || len(obs.OccupyingRequestKeySHA256) != 64) {
				t.Fatalf("bad diagnostic observation: %+v", obs)
			}
		})
	}
	if raw, err := invoke(args("operator", serverPin, capDenialAllocatorConfig{TLS: operatorFiles}, req)); !errors.Is(err, tier1writer.ErrForbidden) || raw != "" {
		t.Fatalf("operator role leaked evidence: %v %q", err, raw)
	}
	before := posted.Load()
	if raw, err := invoke(args("wrong-pin", strings.Repeat("a", 64), capDenialAllocatorConfig{TLS: allocatorFiles}, req)); !errors.Is(err, tier1writer.ErrUnavailable) || raw != "" || posted.Load() != before {
		t.Fatalf("unpinned writer received request or leaked evidence: %v %q", err, raw)
	}
	overridden := req
	overridden.ExpectedLineageID = strings.Repeat("9", 64)
	if raw, err := invoke(args("request-overrides-lineage", serverPin, capDenialAllocatorConfig{TLS: allocatorFiles}, overridden)); !errors.Is(err, tier1writer.ErrCapDenialCaptureInput) || raw != "" || posted.Load() != before {
		t.Fatalf("request file supplied lineage or made a request: %v %q", err, raw)
	}
	invalid := req
	invalid.ExpectedChargedRunner = "runner-name-is-not-the-original-key"
	if raw, err := invoke(args("name-not-key", serverPin, capDenialAllocatorConfig{TLS: allocatorFiles}, invalid)); !errors.Is(err, tier1writer.ErrCapDenialCaptureInput) || raw != "" || posted.Load() != before {
		t.Fatalf("name fallback received request or leaked evidence: %v %q", err, raw)
	}
}
