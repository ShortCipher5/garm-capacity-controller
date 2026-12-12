//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type testContinuityAuthority struct {
	pin     ContinuityPin
	signer  ed25519.PrivateKey
	started time.Time
	readErr error
}

func newTestContinuityAuthority(signer ed25519.PrivateKey) *testContinuityAuthority {
	return &testContinuityAuthority{
		pin: ContinuityPin{
			PublicKeyHex:      hex.EncodeToString(signer.Public().(ed25519.PublicKey)),
			LeaseID:           strings.Repeat("a", 64),
			EnforcementSHA256: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		},
		signer: signer, started: time.Now().UTC().Add(-time.Minute),
	}
}

func signTestContinuity(s ContinuityStatement, signer ed25519.PrivateKey) ContinuityEnvelope {
	msg, _ := canonicalContinuityBytes(s)
	return ContinuityEnvelope{Statement: s, SignatureHex: hex.EncodeToString(ed25519.Sign(signer, msg))}
}

func (a *testContinuityAuthority) read(_ context.Context, req ContinuityRequest) (ContinuityEnvelope, error) {
	if a.readErr != nil {
		return ContinuityEnvelope{}, a.readErr
	}
	now := time.Now().UTC()
	return signTestContinuity(ContinuityStatement{
		Version: ContinuityProofVersion, Mechanism: ContinuityMechanism, Request: req,
		StartedAt: a.started, ContinuousThrough: now, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second),
	}, a.signer), nil
}

func TestContinuityRequiresIndependentExactInterval(t *testing.T) {
	target := testDrainTarget()
	auth := newTestContinuityAuthority(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)))
	binding := BindContinuity(target.Original.PreStart.Allocation, target.RunnerID, target.Original.PreStart.NativeName)
	opening, err := auth.pin.read(t.Context(), auth.read, binding, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	closedAt := time.Now().UTC()
	closing, err := auth.pin.read(t.Context(), auth.read, binding, closedAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.pin.verifySettled(&ContinuityEvidence{Opening: opening, Closing: closing}, binding, closedAt); err != nil {
		t.Fatal(err)
	}

	for name, change := range map[string]func(*ContinuityStatement){
		"partial interval": func(s *ContinuityStatement) {
			s.ContinuousThrough = closedAt.Add(-time.Nanosecond)
		},
		"wrong owner generation": func(s *ContinuityStatement) {
			s.Request.Binding.OwnerIncarnation = auth.pin.LeaseID
		},
		"wrong policy": func(s *ContinuityStatement) {
			s.Request.EnforcementSHA256 = auth.pin.LeaseID
		},
		"wrong boot": func(s *ContinuityStatement) {
			s.Request.Binding.BootID = "replacement"
		},
		"fresh lease after restart": func(s *ContinuityStatement) {
			s.StartedAt = opening.Statement.ObservedAt
		},
		"sampled proof": func(s *ContinuityStatement) { s.Version = "garm-dir-egress-continuity/v1" },
	} {
		t.Run(name, func(t *testing.T) {
			s := closing.Statement
			change(&s)
			e := ContinuityEvidence{Opening: opening, Closing: signTestContinuity(s, auth.signer)}
			if _, err := auth.pin.verifySettled(&e, binding, closedAt); err == nil {
				t.Fatal("accepted invalid interval")
			}
		})
	}

	wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if _, err := auth.pin.verifySettled(&ContinuityEvidence{Opening: opening,
		Closing: signTestContinuity(closing.Statement, wrongKey)}, binding, closedAt); err == nil {
		t.Fatal("accepted proof signed by a different role")
	}
	if err := auth.pin.verify(closing, closing.Statement.Request, closing.Statement.ExpiresAt); err == nil {
		t.Fatal("accepted stale live reply")
	}
	req := closing.Statement.Request
	req.Challenge = opening.Statement.Request.Challenge
	if err := auth.pin.verify(closing, req, closing.Statement.ObservedAt); err == nil {
		t.Fatal("accepted replay on different challenge")
	}
}

func TestContinuityBrokerSignatureAloneCannotCertifySettlement(t *testing.T) {
	target := testDrainTarget()
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	pub := signer.Public().(ed25519.PublicKey)
	pin := newTestContinuityAuthority(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))).pin
	now := time.Now().UTC()
	challenge := strings.Repeat("a", 64)
	env, err := SignDirIntakeFence(DirIntakeFenceStatement{
		Version: DirIntakeFenceVersion, OriginalSHA256: target.Original.Digest(),
		AllocationSHA256: target.Original.PreStart.Allocation.Digest(),
		RunnerID:         target.RunnerID, RunnerName: target.Original.PreStart.NativeName,
		Job: target.Job, CompletedAt: target.CompletedAt, FenceID: strings.Repeat("b", 64),
		Challenge: challenge, ClosedAt: now, ObservedAt: now, ExpiresAt: now.Add(time.Second),
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	if _, err := VerifyDirIntakeFence(raw, pub, target, "", challenge, now); err != nil {
		t.Fatalf("fixture broker signature invalid: %v", err)
	}
	if _, err := VerifyDirIntakeFence(raw, pub, target, "", challenge, now, pin); err == nil {
		t.Fatal("controlled lane accepted a broker-only fence")
	}
}
