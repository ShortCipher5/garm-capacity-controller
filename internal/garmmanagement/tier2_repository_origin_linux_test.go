//go:build linux

package garmmanagement

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestReviewedRepositoryOriginRegistrarCompatibleRecoveryAndStockFailClosed(t *testing.T) {
	ctx := context.Background()
	const createdUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	makeFixture := func(t *testing.T) (*Manager, Tier2RepositoryOriginScope, *demandobserver.RepositoryIdentityReader) {
		t.Helper()
		m, j, remote, _ := setup(t)
		ghReader, s, _, _, _ := originFixture(t, j, remote)
		scope := Tier2RepositoryOriginScope{
			Recipe:             s.Recipe,
			GitHubSource:       s.GitHubSource,
			Controller:         s.Controller,
			CredentialName:     s.CredentialName,
			CredentialID:       s.CredentialID,
			CredentialRevision: "rev-3",
			ForgeEndpoint:      s.ForgeEndpoint,
			GitHubHost:         s.GitHubHost,
			GitHubID:           s.GitHubID,
			GitHubOwnerID:      s.GitHubOwnerID,
			Owner:              s.Owner,
			Name:               s.Name,
		}
		return m, scope, ghReader
	}

	makeOriginClient := func(ts *httptest.Server) *garmapi.RepositoryOriginClient {
		pool := x509.NewCertPool()
		pool.AddCert(ts.Certificate())
		c, err := garmapi.NewRepositoryOriginClient(garmapi.RepositoryOriginClientConfig{
			Endpoint: ts.URL, Token: "origin-token",
			Trust: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}

	// 1. Stock GARM v0.2.2 fails closed on Review without writing journal or sending POST.
	stock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer stock.Close()
	mStock, scopeStock, ghStock := makeFixture(t)
	stockReg, err := NewReviewedRepositoryOriginRegistrar(mStock, makeOriginClient(stock), ghStock, scopeStock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stockReg.Review(ctx); !errors.Is(err, garmapi.ErrOriginCapabilityUnsupported) {
		t.Fatalf("stock GARM should fail closed with ErrOriginCapabilityUnsupported, got %v", err)
	}

	// 2. Compatible origin server: happy path + lost-reply recovery + duplicate conflict.
	dropReplyOnce := false
	conflictOnce := false
	createCalls := 0
	var storedAck *garmapi.RepositoryOriginAck
	compat := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/origin/capabilities":
			_ = json.NewEncoder(w).Encode(garmapi.RepositoryOriginCapabilities{
				Protocol: garmapi.RepositoryOriginProtocol, AtomicRequestKeyedAck: true,
				ImmutableGitHubIdentityBinding: true, DormantDefault: true,
			})
		case "/api/v1/origin/repositories":
			createCalls++
			var in struct {
				garmapi.RepositoryOriginRequest
				PayloadSHA256 string `json:"payload_sha256"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if conflictOnce {
				conflictOnce = false
				w.WriteHeader(http.StatusConflict)
				return
			}
			ack := garmapi.RepositoryOriginAck{
				Protocol: garmapi.RepositoryOriginProtocol, RequestID: in.RequestID, PayloadSHA256: in.PayloadSHA256,
				UUID: createdUUID, ControllerID: in.ControllerID, GitHubHost: in.GitHubHost,
				GitHubRepositoryID: in.GitHubRepositoryID, GitHubOwnerID: in.GitHubOwnerID,
				Owner: in.Owner, Name: in.Name, CredentialID: in.CredentialID,
				CredentialName: in.CredentialName, CredentialRevision: in.CredentialRevision,
				ForgeEndpoint: in.ForgeEndpoint, Dormant: true,
			}
			storedAck = &ack
			if dropReplyOnce {
				dropReplyOnce = false
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ack)
		default:
			if storedAck != nil && (r.URL.Path == "/api/v1/origin/repositories/receipts/"+storedAck.RequestID ||
				r.URL.Path == "/api/v1/origin/repositories/"+storedAck.UUID) {
				_ = json.NewEncoder(w).Encode(storedAck)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer compat.Close()

	// Happy path.
	m1, scope1, gh1 := makeFixture(t)
	reg1, err := NewReviewedRepositoryOriginRegistrar(m1, makeOriginClient(compat), gh1, scope1)
	if err != nil {
		t.Fatal(err)
	}
	rev1, err := reg1.Review(ctx)
	if err != nil {
		t.Fatalf("compatible review failed: %v", err)
	}
	receipt1, err := reg1.Register(ctx, rev1)
	if err != nil || receipt1.RepositoryID != createdUUID || !receipt1.MatchingReadbackObserved {
		t.Fatalf("compatible register failed: %+v, %v", receipt1, err)
	}
	stored, err := reg1.Receipt(ctx)
	if err != nil || stored != receipt1 {
		t.Fatalf("local receipt readback failed: %+v, %v", stored, err)
	}

	// Ambiguous/lost response holds in unknown and recovers read-only without a second POST.
	dropReplyOnce = true
	createCalls = 0
	m2, scope2, gh2 := makeFixture(t)
	reg2, err := NewReviewedRepositoryOriginRegistrar(m2, makeOriginClient(compat), gh2, scope2)
	if err != nil {
		t.Fatal(err)
	}
	rev2, err := reg2.Review(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg2.Register(ctx, rev2); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected ErrOutcomeUnknown on dropped reply, got %v", err)
	}
	if createCalls != 1 {
		t.Fatalf("expected exactly 1 create attempt, got %d", createCalls)
	}
	recovered, err := reg2.RecoverReceipt(ctx)
	if err != nil || recovered.RepositoryID != createdUUID || !recovered.MatchingReadbackObserved {
		t.Fatalf("RecoverReceipt failed: %+v, %v", recovered, err)
	}
	if createCalls != 1 {
		t.Fatalf("RecoverReceipt must never send another POST, createCalls=%d", createCalls)
	}

	// Duplicate/conflict refuses cleanly without adopting any row.
	conflictOnce = true
	m3, scope3, gh3 := makeFixture(t)
	reg3, err := NewReviewedRepositoryOriginRegistrar(m3, makeOriginClient(compat), gh3, scope3)
	if err != nil {
		t.Fatal(err)
	}
	rev3, err := reg3.Review(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg3.Register(ctx, rev3); !errors.Is(err, garmapi.ErrOriginConflict) {
		t.Fatalf("expected ErrOriginConflict on 409, got %v", err)
	}
}
