//go:build linux

package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestBridgePrerequisiteOpaqueEvidenceRequiresQualifiedWitness(t *testing.T) {
	data := []byte("synthetic approved archive bytes")
	_, path := bridgePackageSource(t, data)
	input := bridgePackageFixture(t, data, false)
	now := verifiedBridgeNow()
	clock := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	adminKey, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Address: "192.0.2.10", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(hostKey)), AdminFingerprint: ssh.FingerprintSHA256(adminKey)}
	review, err := target.inspectBridgeDependencyReview(t.Context(), "fixture", input, clock,
		func(context.Context) (Report, error) {
			no := false
			return Report{State: "pristine_missing_dnsmasq", Outcome: "observed", Version: "6.0.4",
				Nonce: strings.Repeat("a", 64), Certificate: strings.Repeat("b", 64),
				NativeArchitecture: "amd64", Eligible: &no}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	host, ok := review.PrerequisiteHostSHA256(now)
	if !ok {
		t.Fatal("fixture review expired")
	}
	trust := BridgePrerequisiteWorkerTrust{PublicKey: pub, MachineIDSHA256: strings.Repeat("a", 64),
		WorkerSourceCommit: strings.Repeat("9", 40), WorkerArtifactSHA256: strings.Repeat("c", 64),
		WorkerIsolationSHA256: strings.Repeat("d", 64), ExpiresAt: now.Add(time.Minute)}
	statement := BridgePrerequisiteWorkerStatement{Protocol: bridgePrerequisiteWorkerProtocol, HostSHA256: host, MachineIDSHA256: trust.MachineIDSHA256,
		ObservationNonce: review.host.ObservationNonce, InputSHA256: input.DocumentSHA256(), ArchiveSHA256: input.Package().SHA256,
		WorkerSourceCommit: trust.WorkerSourceCommit, WorkerArtifactSHA256: trust.WorkerArtifactSHA256,
		WorkerIsolationSHA256: trust.WorkerIsolationSHA256, NativeArchitecture: "amd64", StatusSHA256: strings.Repeat("e", 64), State: BridgePackageAbsent,
		StartedUnixMS: now.Add(-2 * time.Second).UnixMilli(), ReapedUnixMS: now.Add(-time.Second).UnixMilli(), ExpiresUnixMS: now.Add(5 * time.Second).UnixMilli()}
	sign := func(st BridgePrerequisiteWorkerStatement, signer ed25519.PrivateKey) []byte {
		t.Helper()
		raw, e := json.Marshal(st)
		if e != nil {
			t.Fatal(e)
		}
		sig := ed25519.Sign(signer, append([]byte(bridgePrerequisiteWorkerProtocol+"\x00"), raw...))
		wire, e := json.Marshal(bridgePrerequisiteWorkerEnvelope{Statement: st, Signature: sig})
		if e != nil {
			t.Fatal(e)
		}
		return wire
	}
	verify := func(r BridgeDependencyReview, witness []byte, tr BridgePrerequisiteWorkerTrust) (BridgePrerequisiteEvidence, error) {
		return verifyBridgePrerequisiteEvidenceAt(t.Context(), r, path, witness, tr, clock)
	}
	good := sign(statement, priv)
	evidence, err := verify(review, good, trust)
	if err != nil || !evidence.Current(now) || evidence.StatusSHA256() != statement.StatusSHA256 || evidence.MachineIDSHA256() != trust.MachineIDSHA256 || evidence.Package().Action != BridgePackageInstall {
		t.Fatalf("legitimate witness did not produce opaque evidence: %v", err)
	}
	plan, err := evidence.FreezePlan(target, now)
	if err != nil || !plan.Current(now) || !strings.Contains(plan.CanonicalJSON(), evidence.WitnessSHA256()) ||
		!strings.Contains(plan.CanonicalJSON(), evidence.StatusSHA256()) || !strings.Contains(plan.CanonicalJSON(), evidence.InputSHA256()) {
		t.Fatalf("plan digest omitted witness binding: %v", err)
	}
	// A separately authenticated target verifies the same signed witness at a
	// different clock instant and must reconstruct the original approval plan.
	later := now.Add(125 * time.Millisecond)
	targetEvidence, err := verifyBridgePrerequisiteEvidenceAt(t.Context(), review, path, good, trust, func() time.Time { return later })
	if err != nil {
		t.Fatal(err)
	}
	targetPlan, err := targetEvidence.FreezePlan(target, later)
	if err != nil || targetPlan.CanonicalJSON() != plan.CanonicalJSON() {
		t.Fatalf("target reconstruction changed canonical plan: %v", err)
	}

	foreign := target
	foreign.Port++
	if _, err := evidence.FreezePlan(foreign, now); err == nil {
		t.Fatal("plan minted for a replacement host")
	}
	copy := evidence.Package()
	copy.Action = BridgePackageKeep
	if evidence.Package().Action != BridgePackageInstall {
		t.Fatal("proof mutable through getter")
	}
	for _, change := range []func(*BridgePrerequisiteWorkerStatement){
		func(s *BridgePrerequisiteWorkerStatement) { s.ReapedUnixMS = 0 },
		func(s *BridgePrerequisiteWorkerStatement) { s.MachineIDSHA256 = "" },
		func(s *BridgePrerequisiteWorkerStatement) { s.MachineIDSHA256 = strings.Repeat("f", 64) },
		func(s *BridgePrerequisiteWorkerStatement) { s.ObservationNonce = strings.Repeat("f", 64) },
		func(s *BridgePrerequisiteWorkerStatement) { s.InputSHA256 = strings.Repeat("f", 64) },
		func(s *BridgePrerequisiteWorkerStatement) { s.WorkerIsolationSHA256 = strings.Repeat("f", 64) },
		func(s *BridgePrerequisiteWorkerStatement) { s.ArchiveSHA256 = strings.Repeat("f", 64) },
		func(s *BridgePrerequisiteWorkerStatement) { s.ExpiresUnixMS = now.UnixMilli() },
		func(s *BridgePrerequisiteWorkerStatement) {
			s.StartedUnixMS = review.start.Add(-time.Second).UnixMilli()
		},
		func(s *BridgePrerequisiteWorkerStatement) {
			s.State, s.InstalledVersion = BridgePackageInstalled, "2.0-1"
		},
	} {
		mutated := statement
		change(&mutated)
		if got, err := verify(review, sign(mutated, priv), trust); !errors.Is(err, ErrBridgePrerequisiteEvidence) || got.Current(now) {
			t.Fatal("signed mismatch conferred authority", err)
		}
	}
	rotatedController := trust
	rotatedController.MachineIDSHA256 = strings.Repeat("f", 64)
	if got, err := verify(review, good, rotatedController); !errors.Is(err, ErrBridgePrerequisiteEvidence) || got.Current(now) {
		t.Fatal("same pinned witness signer crossed a different configured machine", err)
	}
	if got, err := verify(review, good, BridgePrerequisiteWorkerTrust{}); err == nil || got.Current(now) {
		t.Fatal("withheld signer accepted")
	}
	if got, err := verify(review, append(append([]byte(nil), good...), '\n'), trust); err == nil || got.Current(now) {
		t.Fatal("noncanonical witness accepted")
	}
	if err := os.WriteFile(path, []byte("changed artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := verify(review, good, trust); err == nil || got.Current(now) {
		t.Fatal("old preview substituted for sealed archive")
	}
	now = now.Add(6 * time.Second)
	if _, err := evidence.FreezePlan(target, now); err == nil {
		t.Fatal("expired opaque evidence minted a plan")
	}
	now = time.UnixMilli(statement.StartedUnixMS)
	if evidence.Current(now) {
		t.Fatal("accepted evidence current after clock rollback")
	}
}
