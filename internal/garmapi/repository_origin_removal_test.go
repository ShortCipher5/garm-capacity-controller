package garmapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepositoryOriginRemovalCompatibleAndStockFailClosed(t *testing.T) {
	const repoID = "11111111-2222-4333-8444-555555555555"
	const reqID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	// 1. Stock GARM v0.2.2 (404 on /api/v1/origin/capabilities) fails closed with ErrOriginCapabilityUnsupported.
	stockSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer stockSrv.Close()
	pool1 := x509.NewCertPool()
	pool1.AddCert(stockSrv.Certificate())
	tlsCfg1 := stockSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg1.RootCAs = pool1
	stockClient, err := NewRepositoryOriginClient(RepositoryOriginClientConfig{
		Endpoint: stockSrv.URL, Token: "tok", Trust: tlsCfg1,
	})
	if err != nil {
		t.Fatalf("NewRepositoryOriginClient stock: %v", err)
	}
	defer stockClient.Close()
	if _, err := stockClient.RemoveRepositoryOrigin(context.Background(), RepositoryRemovalRequest{
		RequestID: reqID, RepositoryID: repoID, Reason: "cleanup",
	}); !errors.Is(err, ErrOriginCapabilityUnsupported) {
		t.Fatalf("expected ErrOriginCapabilityUnsupported on stock GARM, got %v", err)
	}

	// 2. Compatible origin server without repository_removal=true also fails closed.
	noRemoveSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == repositoryOriginCapabilitiesPath {
			_ = json.NewEncoder(w).Encode(RepositoryOriginCapabilities{
				Protocol: RepositoryOriginProtocol, AtomicRequestKeyedAck: true,
				ImmutableGitHubIdentityBinding: true, DormantDefault: true, RepositoryRemoval: false,
			})
			return
		}
		t.Fatalf("unexpected DELETE when capability advertised false: %s %s", r.Method, r.URL.Path)
	}))
	defer noRemoveSrv.Close()
	pool2 := x509.NewCertPool()
	pool2.AddCert(noRemoveSrv.Certificate())
	tlsCfg2 := noRemoveSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg2.RootCAs = pool2
	noRemoveClient, err := NewRepositoryOriginClient(RepositoryOriginClientConfig{
		Endpoint: noRemoveSrv.URL, Token: "tok", Trust: tlsCfg2,
	})
	if err != nil {
		t.Fatalf("NewRepositoryOriginClient noRemove: %v", err)
	}
	defer noRemoveClient.Close()
	if _, err := noRemoveClient.RemoveRepositoryOrigin(context.Background(), RepositoryRemovalRequest{
		RequestID: reqID, RepositoryID: repoID, Reason: "cleanup",
	}); !errors.Is(err, ErrOriginCapabilityUnsupported) {
		t.Fatalf("expected ErrOriginCapabilityUnsupported when repository_removal=false, got %v", err)
	}

	// 3. Compatible server advertising repository_removal=true returns verified receipt.
	compatSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == repositoryOriginCapabilitiesPath {
			_ = json.NewEncoder(w).Encode(RepositoryOriginCapabilities{
				Protocol: RepositoryOriginProtocol, AtomicRequestKeyedAck: true,
				ImmutableGitHubIdentityBinding: true, DormantDefault: true, RepositoryRemoval: true,
			})
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == repositoryOriginExactPathPrefix+repoID {
			if r.Header.Get("X-Garm-Origin-Request-ID") != reqID {
				http.Error(w, "missing request id", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(RepositoryRemovalReceipt{
				Protocol:                  RepositoryOriginProtocol,
				RequestID:                 reqID,
				RepositoryID:              repoID,
				Removed:                   true,
				GitHubRepositoryUntouched: true,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer compatSrv.Close()
	pool3 := x509.NewCertPool()
	pool3.AddCert(compatSrv.Certificate())
	tlsCfg3 := compatSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg3.RootCAs = pool3
	compatClient, err := NewRepositoryOriginClient(RepositoryOriginClientConfig{
		Endpoint: compatSrv.URL, Token: "tok", Trust: tlsCfg3,
	})
	if err != nil {
		t.Fatalf("NewRepositoryOriginClient compat: %v", err)
	}
	defer compatClient.Close()
	receipt, err := compatClient.RemoveRepositoryOrigin(context.Background(), RepositoryRemovalRequest{
		RequestID: reqID, RepositoryID: repoID, Reason: "decommission repo registration",
	})
	if err != nil || !receipt.Removed || !receipt.GitHubRepositoryUntouched {
		t.Fatalf("expected verified removal receipt, got receipt=%+v err=%v", receipt, err)
	}
}
