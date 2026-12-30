//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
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

func TestNativeGatewaySuccessorExclusionHeldInventoryStartup(t *testing.T) {
	ctx := t.Context()
	f := setupTier1PoolSizes(t, nativeidentity.DirStorageBackend, "bridge", true, false, nil, fixtureLayout{exclusivePilot: true, inventoryAge: 4 * time.Second, firstKey: func(c, g, h string) string { return DeterministicOperationID("first", c+g+h) }})
	store, e := admission.OpenActiveTier1UnactivatedSQLite(ctx, f.dbPath, f.idPath)
	if e != nil {
		t.Fatal(e)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	startServer := func(s *admission.SQLiteStore) (*Client, *httptest.Server) {
		srv := &Server{store: s, serverLeafFP: f.writer1FP, expectedLineageID: f.lineageID, gatewaySuccessorReviewPublicKey: pub,
			tlsConfig: &tls.Config{Certificates: f.writer1TLS.Certificates, ClientCAs: f.writer1TLS.RootCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}}
		ts := httptest.NewUnstartedServer(srv)
		ts.TLS = srv.TLSConfig()
		ts.StartTLS()
		op, e := NewClient(ClientConfig{Endpoint: ts.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID}, f.operatorTLS)
		if e != nil {
			t.Fatal(e)
		}
		return op, ts
	}
	op, ts := startServer(store)
	if _, e = op.SetGrantsPaused(ctx, DeterministicOperationID("pause", "restart"), 1, true); e != nil {
		t.Fatal(e)
	}
	st, e := op.Status(ctx)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := admission.InspectPausedProspectivePilot(ctx, f.dbPath, f.idPath, admission.PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: st})
	if e != nil {
		t.Fatal(e)
	}
	p := proof.Prospective
	req := admission.GatewaySuccessorExclusionRequest{OperationID: DeterministicOperationID("lock", "restart"), PlanSHA256: DeterministicOperationID("plan", "restart"), LineageID: p.LineageID, AuthorityID: p.AuthorityID, ControllerID: p.ControllerID, QualificationID: p.QualificationID, ActivationSHA256: p.ActivationSHA256, PauseOperationSHA256: p.PauseOperationSHA256, PauseOperationSequence: p.PauseOperationSequence, Generation: p.Generation, ReviewKeySHA256: admission.GatewaySuccessorReviewKeySHA256(pub), HeldUntil: time.Now().UTC().Add(time.Second)}
	lock, e := op.AcquireGatewaySuccessorExclusion(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	// Native strict JSON must accept nested exact contract, but refuse unknown
	// and duplicate fields (including those inside the embedded request).
	roundTrip := func(v any, target any) {
		t.Helper()
		raw, _ := json.Marshal(v)
		if e := gatewayrpc.Decode(bytes.NewReader(raw), target); e != nil {
			t.Fatalf("native strict decode: %v", e)
		}
		if !reflect.DeepEqual(raw, mustJSON(target)) {
			t.Fatal("noncanonical round trip")
		}
	}
	var decoded admission.GatewaySuccessorExclusion
	roundTrip(lock, &decoded)
	var legacyProof admission.PilotWriterObservation
	roundTrip(proof, &legacyProof)
	raw := mustJSON(lock)
	for _, bad := range [][]byte{append([]byte(`{"Unknown":true,`), raw[1:]...), bytes.Replace(raw, []byte(`"OperationID":`), []byte(`"OperationID":"duplicate","OperationID":`), 1), bytes.Replace(raw, []byte(`"Request":`), []byte(`"request":`), 1)} {
		if gatewayrpc.Decode(bytes.NewReader(bad), &decoded) == nil {
			t.Fatal("malformed lock accepted")
		}
	}
	op.Close()
	ts.Close()
	if e = store.Close(); e != nil {
		t.Fatal(e)
	}
	// Restart after the finite effect window has already expired. The lock
	// remains held and the real guarded inventory Start must not exit.
	time.Sleep(time.Until(lock.HeldUntil) + 20*time.Millisecond)
	store, e = admission.OpenActiveTier1UnactivatedSQLite(ctx, f.dbPath, f.idPath)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	op, ts = startServer(store)
	defer op.Close()
	defer ts.Close()
	act, _, e := store.LookupTier1Activation(ctx)
	if e != nil {
		t.Fatal(e)
	}
	src := f.dirStockSource
	stock, e := garmapi.NewManagedControllerInventory(src.Endpoint, src.ManagedServerKeyPin, src.ManagedControllerID, src.TLS, []string{"stock"})
	if e != nil {
		t.Fatal(e)
	}
	defer stock.Close()
	var calls atomic.Int32
	rec := GuardedDirInventoryReconciler{Store: store, Stock: stock, Hosts: map[string]GuardedDirHostInventory{}}
	for _, birth := range act.Spec.BirthScopes {
		rec.Hosts[birth.Scope.Host] = func(context.Context) (dirinventory.Observation, error) {
			calls.Add(1)
			return dirinventory.Observation{Host: birth.Scope.Host, HostIdentitySHA256: birth.Scope.HostIdentitySHA256, BootID: birth.BootID, ObservedAt: time.Now().UTC(), Generations: []dirinventory.Generation{}}, nil
		}
	}
	stop, e := rec.Start(ctx)
	if e != nil {
		t.Fatal("held installed reconciler startup", e)
	}
	defer stop()
	held, e := op.Status(ctx)
	if e != nil || held.GatewaySuccessorExclusion == nil || held.GatewaySuccessorExclusion.LockID != lock.LockID || held.GatewaySuccessorExclusionRelease != nil {
		t.Fatal("held status", e)
	}
	heldProof, e := admission.InspectPausedProspectivePilot(ctx, f.dbPath, f.idPath, admission.PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: held})
	if e != nil {
		t.Fatal(e)
	}
	var decodedProof admission.PilotWriterObservation
	roundTrip(heldProof, &decodedProof)
	time.Sleep(guardedInventoryInterval(4*time.Second) + 100*time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("collector ran while held")
	}
	st, e = op.Status(ctx)
	if e != nil || st.AuditSequence != held.AuditSequence {
		t.Fatal("held audit advanced", e)
	}
	rel := admission.GatewaySuccessorExclusionRelease{LockID: lock.LockID, PlanSHA256: lock.PlanSHA256, LineageID: lock.LineageID, AuthorityID: lock.AuthorityID, ControllerID: lock.ControllerID, QualificationID: lock.QualificationID, Generation: lock.Generation, AcquisitionSequence: lock.AuditSequence, OperationID: DeterministicOperationID("release", "restart"), Outcome: "completed", EvidenceSHA256: DeterministicOperationID("evidence", "restart"), ReceiptSHA256: DeterministicOperationID("receipt", "restart"), IssuedAt: time.Now().UTC()}
	release, e := op.ReleaseGatewaySuccessorExclusion(ctx, GatewaySuccessorExclusionReleaseRequest{Release: rel, Signature: hex.EncodeToString(ed25519.Sign(key, admission.GatewaySuccessorExclusionReleaseSigningBytes(rel)))})
	if e != nil {
		t.Fatal("signed release", e)
	}
	var decodedRelease admission.GatewaySuccessorExclusionReleaseRecord
	roundTrip(release, &decodedRelease)
	releaseRaw := mustJSON(release)
	for _, bad := range [][]byte{bytes.Replace(releaseRaw, []byte(`"Release":`), []byte(`"release":`), 1), bytes.Replace(releaseRaw, []byte(`"OperationID":`), []byte(`"OperationID":"duplicate","OperationID":`), 1), append([]byte(`{"Unknown":true,`), releaseRaw[1:]...)} {
		if gatewayrpc.Decode(bytes.NewReader(bad), &decodedRelease) == nil {
			t.Fatal("invalid release accepted")
		}
	}

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if rec.ReaderEvidence().Complete && calls.Load() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !rec.ReaderEvidence().Complete || calls.Load() < 2 {
		t.Fatalf("collector did not recover after release: readers=%d", calls.Load())
	}
	after, e := op.Status(ctx)
	if e != nil || after.AuditSequence <= release.AuditSequence {
		t.Fatal("post-release inventory did not complete", e)
	}
}
func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
