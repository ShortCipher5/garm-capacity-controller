package incussetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func reviewBridgeTarget(t *testing.T) Target {
	host, admin := signer(t), signer(t)
	return Target{Address: "192.0.2.20", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
}

func bridgeReviewReport() Report {
	no := false
	return Report{State: "pristine_missing_dnsmasq", Outcome: "observed", Version: "6.0.4",
		Nonce: strings.Repeat("a", 64), Certificate: strings.Repeat("b", 64), NativeArchitecture: "amd64", Eligible: &no,
		BridgeAPTHint: &BridgeAPTHint{Status: "unverified_local_candidate", Version: "9.99", Architecture: "amd64"}}
}

func reviewBridgeInput(t *testing.T) VerifiedBridgeDependencyInput {
	t.Helper()
	raw, digest := verifiedBridgeDocument(t, func(document map[string]any) {
		document["valid_until"] = "2026-12-03T06:31:00Z"
	})
	input, err := DecodeVerifiedBridgeDependencyInput(raw, digest, verifiedBridgeNow())
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func TestBridgeDependencyReviewExactObservedHostAndInput(t *testing.T) {
	start := verifiedBridgeNow()
	target, input, report := reviewBridgeTarget(t), reviewBridgeInput(t), bridgeReviewReport()
	r, err := target.inspectBridgeDependencyReview(context.Background(), "fixture", input,
		func() time.Time { return start }, func(ctx context.Context) (Report, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("unbounded inspection")
			}
			return report, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	v, ok := r.previewAt(start)
	if !ok || v.Status != "review_only_not_applied" || v.Applied || v.InputSHA256 != input.DocumentSHA256() ||
		!v.ExpiresAt.Equal(start.Add(time.Minute)) || v.Package != input.Package() || v.Package.Version == report.BridgeAPTHint.Version {
		t.Fatalf("unexpected review preview: %+v", v)
	}
	sum := sha256.Sum256(v.Plan)
	var body bridgeDependencyCanonical
	if hex.EncodeToString(sum[:]) != v.PlanSHA256 || json.Unmarshal(v.Plan, &body) != nil ||
		body.Target.ID != "fixture" || body.Target.Address != target.Address || body.Daemon.CertificateSHA256 != report.Certificate ||
		body.NativeArchitecture != report.NativeArchitecture || body.ObservationNonce != report.Nonce ||
		len(body.Packages) != 1 || body.Packages[0].Archive.ArchiveSHA256 != input.Package().SHA256 ||
		body.Packages[0].Action != BridgePackageInstall {
		t.Fatalf("plan lost exact binding: %+v", body)
	}
	v.Plan[0] = '!'
	if fresh, ok := r.previewAt(start); !ok || !json.Valid(fresh.Plan) {
		t.Fatal("preview mutation changed the held plan")
	}
	for _, invalid := range []time.Time{start.Add(-time.Nanosecond), start.Add(time.Minute)} {
		if got, ok := r.previewAt(invalid); ok || got.Plan != nil {
			t.Fatal("stale review exposed plan data")
		}
	}
}

func TestBridgeDependencyReviewRefusesUnboundInspection(t *testing.T) {
	start := verifiedBridgeNow()
	target, input := reviewBridgeTarget(t), reviewBridgeInput(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Report)
		step   time.Duration
	}{
		{name: "old observation", step: bridgeReviewInspectMax},
		{name: "rolled back clock", step: -time.Second},
		{name: "diagnosis only", mutate: func(r *Report) { r.Certificate = ""; r.NativeArchitecture = "" }},
		{name: "other arch", mutate: func(r *Report) { r.NativeArchitecture = "arm64" }},
		{name: "other state", mutate: func(r *Report) { r.State = "configured" }},
		{name: "bogus nonce", mutate: func(r *Report) { r.Nonce = "wrong" }},
		{name: "apply outcome", mutate: func(r *Report) { r.Outcome = "changed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, report := start, bridgeReviewReport()
			if tc.mutate != nil {
				tc.mutate(&report)
			}
			got, err := target.inspectBridgeDependencyReview(context.Background(), "fixture", input,
				func() time.Time { return now }, func(context.Context) (Report, error) {
					now = now.Add(tc.step)
					return report, nil
				})
			if _, ok := got.previewAt(now); ok || !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("unexpected plan from unbound evidence: %v", err)
			}
		})
	}
}
