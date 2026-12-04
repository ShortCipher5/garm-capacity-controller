package incussetup

import (
	"context"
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
	if !ok || v.Status != "verified_candidate_pending_package_state" || v.Applied || !v.PackageStateInspectionRequired ||
		v.InputSHA256 != input.DocumentSHA256() || !v.ObservedAt.Equal(start) ||
		!v.ExpiresAt.Equal(start.Add(time.Minute)) || v.Package != input.Package() || v.Package.Version == report.BridgeAPTHint.Version {
		t.Fatalf("unexpected review candidate: %+v", v)
	}
	if v.Host.Target.ID != "fixture" || v.Host.Target.Address != target.Address || v.Host.Daemon.CertificateSHA256 != report.Certificate ||
		v.Host.NativeArchitecture != report.NativeArchitecture || v.Host.ObservationNonce != report.Nonce {
		t.Fatalf("candidate lost exact host binding: %+v", v.Host)
	}
	encoded, err := json.Marshal(v)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(encoded, &fields) != nil {
		t.Fatal("cannot project the candidate")
	}
	for _, key := range []string{"plan", "plan_sha256", "action", "before", "review_digest", "may_apply"} {
		if _, present := fields[key]; present {
			t.Fatalf("candidate leaked package state or approval hint: %q", key)
		}
	}
	v.Host.ObservationNonce = "changed"
	v.Package.Version = "changed"
	if fresh, ok := r.previewAt(start); !ok || fresh.Package.Version != input.Package().Version || fresh.Host.ObservationNonce != report.Nonce {
		t.Fatal("preview mutation changed the held candidate")
	}
	for _, invalid := range []time.Time{start.Add(-time.Nanosecond), start.Add(time.Minute)} {
		if got, ok := r.previewAt(invalid); ok || got != (BridgeDependencyReviewPreview{}) {
			t.Fatal("stale review exposed candidate data")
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
		{name: "unsupported daemon", mutate: func(r *Report) { r.Version = "9.0.0" }},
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
				t.Fatalf("unexpected candidate from unbound evidence: %v", err)
			}
		})
	}
}

func TestSingleBridgeDependencyInspectionDoesNotPromoteTheAPTHint(t *testing.T) {
	start := verifiedBridgeNow()
	target, input, report := reviewBridgeTarget(t), reviewBridgeInput(t), bridgeReviewReport()
	for _, tc := range []struct {
		name        string
		input       VerifiedBridgeDependencyInput
		pause       time.Duration
		wantPreview bool
	}{
		{"exact", input, 0, true},
		{"absent", VerifiedBridgeDependencyInput{}, 0, false},
		{"stale evidence never blocks diagnosis", input, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := start
			calls := 0
			ctx := context.Background()
			diagnosis, review, err := target.inspectWithBridgeDependencyReview(ctx, "fixture", tc.input,
				func() time.Time { return now },
				func(ctx context.Context) (Report, error) {
					calls++
					if _, ok := ctx.Deadline(); !ok {
						t.Error("single authenticated read was unbounded")
					}
					now = now.Add(tc.pause)
					return report, nil
				})
			if err != nil || calls != 1 || diagnosis.State != report.State || diagnosis.Nonce != report.Nonce {
				t.Fatalf("ordinary diagnosis not retained: calls %d err %v", calls, err)
			}
			p, ok := review.previewAt(now)
			if ok != tc.wantPreview || ok && (p.Package.Version == diagnosis.BridgeAPTHint.Version || p.RemainingMilliseconds != 60_000) {
				t.Fatalf("unexpected candidate: %+v", p)
			}
			if _, ok := review.previewAt(start.Add(time.Minute - time.Nanosecond)); ok {
				t.Fatal("submillisecond remaining lease was exported as current")
			}
		})
	}
}
