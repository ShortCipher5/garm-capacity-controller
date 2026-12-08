package garmapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepositoryOriginClientCompatibleAndFailClosedOnStockGARM(t *testing.T) {
	ctx := context.Background()
	wantReq := RepositoryOriginRequest{
		Protocol:           RepositoryOriginProtocol,
		RequestID:          "11111111-2222-4333-8444-555555555555",
		ControllerID:       "22222222-3333-4444-8555-666666666666",
		GitHubHost:         "github.com",
		GitHubRepositoryID: 424242,
		GitHubOwnerID:      9001,
		Owner:              "example-org",
		Name:               "example-repo",
		CredentialID:       7,
		CredentialName:     "gh-app-cred",
		CredentialRevision: "rev-3",
		ForgeEndpoint:      "github-com",
		Dormant:            true,
	}
	const createdUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	makeClient := func(ts *httptest.Server) *RepositoryOriginClient {
		pool := x509.NewCertPool()
		pool.AddCert(ts.Certificate())
		c, err := NewRepositoryOriginClient(RepositoryOriginClientConfig{
			Endpoint: ts.URL,
			Token:    "origin-writer-token",
			Trust:    &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}

	// 1. Stock GARM v0.2.2 returns 404 on origin capability and create endpoints -> fails closed.
	stock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer stock.Close()
	stockClient := makeClient(stock)
	if err := stockClient.ProbeOriginCapability(ctx); !errors.Is(err, ErrOriginCapabilityUnsupported) {
		t.Fatalf("expected ErrOriginCapabilityUnsupported on stock GARM, got %v", err)
	}
	if _, err := stockClient.CreateRepositoryOrigin(ctx, wantReq); !errors.Is(err, ErrOriginCapabilityUnsupported) {
		t.Fatalf("expected ErrOriginCapabilityUnsupported on stock create, got %v", err)
	}

	// 2. Compatible origin endpoint: probe, create, duplicate conflict, ambiguous 500, and read-only receipt recovery.
	mode := "ok"
	compat := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer origin-writer-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ack := RepositoryOriginAck{
			Protocol:           RepositoryOriginProtocol,
			RequestID:          wantReq.RequestID,
			PayloadSHA256:      wantReq.PayloadSHA256(),
			UUID:               createdUUID,
			ControllerID:       wantReq.ControllerID,
			GitHubHost:         wantReq.GitHubHost,
			GitHubRepositoryID: wantReq.GitHubRepositoryID,
			GitHubOwnerID:      wantReq.GitHubOwnerID,
			Owner:              wantReq.Owner,
			Name:               wantReq.Name,
			CredentialID:       wantReq.CredentialID,
			CredentialName:     wantReq.CredentialName,
			CredentialRevision: wantReq.CredentialRevision,
			ForgeEndpoint:      wantReq.ForgeEndpoint,
			Dormant:            true,
		}
		switch r.URL.Path {
		case repositoryOriginCapabilitiesPath:
			_ = json.NewEncoder(w).Encode(RepositoryOriginCapabilities{
				Protocol:                       RepositoryOriginProtocol,
				AtomicRequestKeyedAck:          true,
				ImmutableGitHubIdentityBinding: true,
				DormantDefault:                 true,
			})
		case repositoryOriginCreatePath:
			switch mode {
			case "conflict":
				w.WriteHeader(http.StatusConflict)
			case "ambiguous":
				w.WriteHeader(http.StatusInternalServerError)
			case "mismatched_owner":
				ack.GitHubOwnerID = 999999
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(ack)
			default:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(ack)
			}
		case repositoryOriginReceiptPathPrefix + wantReq.RequestID,
			repositoryOriginExactPathPrefix + createdUUID:
			_ = json.NewEncoder(w).Encode(ack)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer compat.Close()

	c := makeClient(compat)
	if err := c.ProbeOriginCapability(ctx); err != nil {
		t.Fatalf("compatible capability probe failed: %v", err)
	}
	ack, err := c.CreateRepositoryOrigin(ctx, wantReq)
	if err != nil || ack.UUID != createdUUID {
		t.Fatalf("compatible create failed: %+v, %v", ack, err)
	}
	rec, err := c.ReadOriginReceipt(ctx, wantReq)
	if err != nil || rec != ack {
		t.Fatalf("receipt recovery mismatch: %+v, %v", rec, err)
	}
	exact, err := c.ReadExactRepository(ctx, createdUUID, wantReq)
	if err != nil || exact != ack {
		t.Fatalf("exact readback mismatch: %+v, %v", exact, err)
	}

	mode = "conflict"
	if _, err := c.CreateRepositoryOrigin(ctx, wantReq); !errors.Is(err, ErrOriginConflict) {
		t.Fatalf("expected ErrOriginConflict, got %v", err)
	}
	mode = "ambiguous"
	if _, err := c.CreateRepositoryOrigin(ctx, wantReq); !errors.Is(err, ErrOriginAmbiguous) {
		t.Fatalf("expected ErrOriginAmbiguous on 500, got %v", err)
	}
	mode = "mismatched_owner"
	if _, err := c.CreateRepositoryOrigin(ctx, wantReq); !errors.Is(err, ErrOriginAmbiguous) {
		t.Fatalf("expected ErrOriginAmbiguous on mismatched numeric owner ID, got %v", err)
	}
}
