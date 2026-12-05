//go:build linux

package tier1writer

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestTier1WriterClientPinsLeafDuringTLS13Handshake(t *testing.T) {
	pki := newWriterTestPKI(t)
	server, serverFP := pki.mintTLS(t, "fixture-writer", false)
	_, wrongFP := pki.mintTLS(t, "other-trusted-writer", false)
	operator, operatorFP := pki.mintTLS(t, "fixture-operator", true)

	var handled atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled.Add(1)
		leaf := verifiedPeerLeaf(r.TLS)
		if r.Method != http.MethodGet || r.URL.Path != RouteStatus ||
			leaf == nil || LeafFingerprint(leaf) != operatorFP {
			t.Error("request did not reach handler with the completed pinned mTLS session")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		incomplete := *r.TLS
		incomplete.HandshakeComplete = false
		if verifiedPeerLeaf(&incomplete) != nil {
			t.Error("HTTP verification accepted an incomplete handshake")
		}
		writeJSON(w, http.StatusOK, admission.Tier1ActiveStatusReport{})
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: server.Certificates,
		ClientCAs:    pki.roots.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status := func(pin string, trust *tls.Config) error {
		c, err := NewClient(ClientConfig{Endpoint: srv.URL, ServerLeafFingerprint: pin}, trust)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Status(ctx)
		return err
	}

	if err := status(serverFP, operator); err != nil || handled.Load() != 1 {
		t.Fatalf("valid TLS 1.3 writer did not reach HTTP exactly once: calls=%d error=%v", handled.Load(), err)
	}
	if err := status(wrongFP, operator); !errors.Is(err, ErrUnavailable) || handled.Load() != 1 {
		t.Fatalf("same-CA wrong writer pin reached HTTP or returned unexpected error: calls=%d error=%v", handled.Load(), err)
	}
	untrusted := operator.Clone()
	untrusted.RootCAs = newWriterTestPKI(t).roots
	if err := status(serverFP, untrusted); !errors.Is(err, ErrUnavailable) || handled.Load() != 1 {
		t.Fatalf("correct pin without trusted CA reached HTTP or returned unexpected error: calls=%d error=%v", handled.Load(), err)
	}
}
