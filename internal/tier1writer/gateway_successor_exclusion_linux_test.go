//go:build linux

package tier1writer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestNativeGatewaySuccessorExclusionRPCSerialization(t *testing.T) {
	for _, action := range []string{"resume", "fence", "policy"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			f := setupTier1PoolSizes(t, nativeidentity.DirStorageBackend, "bridge", true, false, nil, fixtureLayout{exclusivePilot: true, firstKey: func(c, g, h string) string { return DeterministicOperationID("first", c+g+h) }})
			// Unactivated opener is intentionally the native fixture's serving
			// substitute in the local sandbox (installed anchor qualification separate).
			store, e := admission.OpenActiveTier1UnactivatedSQLite(ctx, f.dbPath, f.idPath)
			if e != nil {
				t.Fatal(e)
			}
			defer store.Close()
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			srv := &Server{store: store, serverLeafFP: f.writer1FP, expectedLineageID: f.lineageID, gatewaySuccessorReviewPublicKey: pub,
				tlsConfig: &tls.Config{Certificates: f.writer1TLS.Certificates, ClientCAs: f.writer1TLS.RootCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}}
			ts := httptest.NewUnstartedServer(srv)
			ts.TLS = srv.TLSConfig()
			ts.StartTLS()
			defer ts.Close()
			op, e := NewClient(ClientConfig{Endpoint: ts.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID}, f.operatorTLS)
			if e != nil {
				t.Fatal(e)
			}
			defer op.Close()
			if _, e = op.SetGrantsPaused(ctx, DeterministicOperationID("pause", action), 1, true); e != nil {
				t.Fatal("pause", e)
			}
			st, e := op.Status(ctx)
			if e != nil {
				t.Fatal(e)
			}
			proof, e := admission.InspectPausedProspectivePilot(ctx, f.dbPath, f.idPath, admission.PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: st})
			if e != nil {
				t.Fatal("strict initial proof", e)
			}
			p := proof.Prospective
			req := admission.GatewaySuccessorExclusionRequest{OperationID: DeterministicOperationID("lock", action), PlanSHA256: DeterministicOperationID("plan", action), LineageID: p.LineageID, AuthorityID: p.AuthorityID, ControllerID: p.ControllerID, QualificationID: p.QualificationID, ActivationSHA256: p.ActivationSHA256, PauseOperationSHA256: p.PauseOperationSHA256, PauseOperationSequence: p.PauseOperationSequence, Generation: p.Generation, ReviewKeySHA256: admission.GatewaySuccessorReviewKeySHA256(pub), HeldUntil: time.Now().UTC().Add(time.Minute)}
			policy, e := store.BrokerPolicy(ctx)
			if e != nil {
				t.Fatal(e)
			}
			leaf, e := x509.ParseCertificate(f.operatorTLS.Certificates[0].Certificate[0])
			if e != nil {
				t.Fatal(e)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			go func() { <-start; _, e := op.AcquireGatewaySuccessorExclusion(ctx, req); results <- e }()
			go func() {
				<-start
				var e error
				if action == "resume" {
					_, e = op.SetGrantsPaused(ctx, DeterministicOperationID("resume", action), 1, false)
				} else if action == "policy" {
					_, _, e = store.ReplaceActiveBrokerPolicy(ctx, admission.Tier1WriterEnvelope{OperationID: DeterministicOperationID("policy", action), Generation: 1, Role: admission.Tier1RoleOperator, CallerFingerprint: LeafFingerprint(leaf)}, policy)
				} else {
					_, e = op.FenceAuthority(ctx, DeterministicOperationID("fence", action), 1, "test")
				}
				results <- e
			}()
			close(start)
			a, b := <-results, <-results
			if (a == nil) == (b == nil) {
				t.Fatalf("expected exactly one success: %v / %v", a, b)
			}
		})
	}
}
