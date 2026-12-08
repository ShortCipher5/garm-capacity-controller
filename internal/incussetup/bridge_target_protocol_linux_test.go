//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"sync/atomic"
	"testing"
	"time"
)

func bridgeTargetFixtureCert(t *testing.T, usage x509.ExtKeyUsage) (tls.Certificate, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, bridgeWitnessDigest(der)
}

func TestBridgeTargetMutualPinnedExchange(t *testing.T) {
	server, serverPin := bridgeTargetFixtureCert(t, x509.ExtKeyUsageServerAuth)
	client, clientPin := bridgeTargetFixtureCert(t, x509.ExtKeyUsageClientAuth)
	impostor, _ := bridgeTargetFixtureCert(t, x509.ExtKeyUsageClientAuth)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAnyClientCert, VerifyConnection: bridgeTargetVerifyPeer(clientPin, x509.ExtKeyUsageClientAuth)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var seen atomic.Int32
	exited := make(chan error, 1)
	go func() {
		exited <- bridgeTargetServe(ctx, l, func(ctx context.Context, r BridgeTargetRequest) BridgeTargetResponse {
			seen.Add(1)
			return BridgeTargetResponse{Protocol: r.Protocol, Method: r.Method, Status: "ok", Witness: []byte("signed-only-fixture")}
		})
	}()
	defer func() { cancel(); l.Close(); <-exited }()
	req := BridgeTargetRequest{Protocol: BridgeTargetProtocol, Method: "produce", Challenge: &BridgePrerequisiteWitnessChallenge{MachineIDSHA256: bridgeWitnessDigest([]byte("physical target"))}}
	if _, err := ExchangeBridgeTarget(ctx, l.Addr().String(), impostor, serverPin, req); err == nil {
		t.Fatal("untrusted client admitted")
	}
	if _, err := ExchangeBridgeTarget(ctx, l.Addr().String(), client, clientPin, req); err == nil {
		t.Fatal("untrusted server admitted")
	}
	got, err := ExchangeBridgeTarget(ctx, l.Addr().String(), client, serverPin, req)
	if err != nil || string(got.Witness) != "signed-only-fixture" || seen.Load() != 1 {
		t.Fatalf("valid exchange absent: %#v %v calls=%v", got, err, seen.Load())
	}
}

func TestBridgeTargetFrameRejectsNoncanonicalAndOversize(t *testing.T) {
	for _, s := range []string{`{"protocol":"garm-bridge-target/v2","method":"produce","method":"dispatch"}`, `{"protocol":"garm-bridge-target/v2","method":"produce","extra":false}`, `{"Protocol":"garm-bridge-target/v2","method":"produce"}`} {
		raw := make([]byte, 4)
		binary.BigEndian.PutUint32(raw, uint32(len(s)))
		raw = append(raw, []byte(s)...)
		var req BridgeTargetRequest
		if bridgeTargetRead(bytes.NewReader(raw), &req) == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	raw := make([]byte, 4)
	binary.BigEndian.PutUint32(raw, bridgeTargetFrameMax+1)
	if bridgeTargetRead(bytes.NewReader(raw), new(BridgeTargetRequest)) == nil {
		t.Fatal("oversize accepted")
	}
}

func TestBridgeTargetResponseRequiresExactOriginalReceipt(t *testing.T) {
	s := BridgePrerequisiteApplyStatement{AttemptSHA256: bridgeWitnessDigest([]byte("attempt")), PlanSHA256: bridgeWitnessDigest([]byte("plan"))}
	req := BridgeTargetRequest{Protocol: BridgeTargetProtocol, Method: "receipt", Approval: &BridgePrerequisiteApplyApproval{Statement: s}}
	out := BridgeTargetResponse{Protocol: req.Protocol, Method: req.Method, Status: "ok", Result: &BridgePrerequisiteApplyResult{State: BridgeApplyVerifiedFiniteClosure, AttemptSHA256: s.AttemptSHA256, PlanSHA256: s.PlanSHA256, AfterStatusSHA256: s.AttemptSHA256, ClosureSHA256: s.PlanSHA256}}
	if !out.validFor(req) {
		t.Fatal("valid receipt rejected")
	}
	out.Result.AttemptSHA256 = s.PlanSHA256
	if out.validFor(req) {
		t.Fatal("foreign receipt accepted")
	}
}

func TestBridgeTargetProtocolRefusesUnpinnedAndMismatchedWire(t *testing.T) {
	machine := bridgeWitnessDigest([]byte("stable physical target"))
	request := BridgeTargetRequest{Protocol: BridgeTargetProtocol, Method: "dispatch",
		Challenge: &BridgePrerequisiteWitnessChallenge{MachineIDSHA256: machine}, Witness: []byte("fixture-witness"),
		Approval: &BridgePrerequisiteApplyApproval{Statement: BridgePrerequisiteApplyStatement{
			Protocol: bridgeInstallApprovalProtocol, MachineIDSHA256: machine,
			AttemptSHA256: bridgeWitnessDigest([]byte("attempt")), PlanSHA256: bridgeWitnessDigest([]byte("plan")),
		}, Signature: make([]byte, ed25519.SignatureSize)}}
	if !request.valid() {
		t.Fatal("exact transport request rejected")
	}
	request.Approval.Statement.MachineIDSHA256 = bridgeWitnessDigest([]byte("wrong machine"))
	if request.valid() {
		t.Fatal("challenge approval mismatch became dispatchable")
	}
	request.Approval.Statement.MachineIDSHA256 = ""
	if request.valid() {
		t.Fatal("unpinned approval became dispatchable")
	}
	request.Approval.Statement.MachineIDSHA256 = machine
	request.Protocol = "garm-bridge-target/v1"
	if request.valid() {
		t.Fatal("legacy protocol upgraded itself")
	}
}
