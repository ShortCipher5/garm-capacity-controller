package incussetup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func verifiedBridgeDocument(t *testing.T, mutate func(map[string]any)) ([]byte, string) {
	t.Helper()
	doc := map[string]any{
		"schema":                       "incus-bridge-dependency-input/v1",
		"architecture":                 "amd64",
		"snapshot":                     "2026-12-03T00:00:00Z",
		"reference_time":               "2026-12-03T00:05:00Z",
		"release_date":                 "2026-12-01T00:00:00Z",
		"valid_until":                  nil,
		"verified_signer_fingerprints": []string{strings.Repeat("A", 40), strings.Repeat("B", 40)},
		"packages": []map[string]any{{
			"name": "dnsmasq-base", "version": "2.91-1+deb13u2", "architecture": "amd64",
			"filename": "pool/main/d/dnsmasq/dnsmasq-base_2.91-1+deb13u2_amd64.deb",
			"size":     40, "sha256": strings.Repeat("4", 64), "suite": "trixie",
			"release_sha256": strings.Repeat("1", 64), "index_sha256": strings.Repeat("2", 64),
		}},
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func verifiedBridgeBinding(t *testing.T) VerifiedBridgeBinding {
	t.Helper()
	in := bridgeDependencyFixture(t)
	return VerifiedBridgeBinding{
		TargetID: in.TargetID, Target: in.Target, Daemon: in.Daemon,
		ObservationNonce: in.ObservationNonce, NativeArchitecture: in.NativeArchitecture,
		ObservedAt: in.ObservedAt, ExpiresAt: in.ExpiresAt,
	}
}

func TestVerifiedBridgeInputFreezesExactReviewedPlan(t *testing.T) {
	b := verifiedBridgeBinding(t)
	raw, digest := verifiedBridgeDocument(t, nil)
	in, err := DecodeVerifiedBridgeDependencyInput(raw, digest, b.ObservedAt)
	if err != nil || in.DocumentSHA256() != digest || in.Package.Suite != "trixie" || in.ValidUntil != nil {
		t.Fatalf("valid document refused: %v", err)
	}
	plan, err := FreezeVerifiedBridgeDependencyPlan(in, b, b.ObservedAt)
	if err != nil || !plan.Current(b.ObservedAt) {
		t.Fatalf("verified input did not freeze: %v", err)
	}
	for _, bound := range []string{
		`"name":"dnsmasq-base"`, `"version":"2.91-1+deb13u2"`, `"suite":"trixie"`,
		`"archive_sha256":"` + strings.Repeat("4", 64) + `"`, `"native_architecture":"amd64"`,
		`"state":"pristine_missing_dnsmasq"`, `"action":"install"`, `"before":"absent"`,
	} {
		if !strings.Contains(plan.CanonicalJSON(), bound) {
			t.Fatalf("review does not bind %s: %s", bound, plan.CanonicalJSON())
		}
	}
	moved, err := FreezeVerifiedBridgeDependencyPlan(in, b, b.ObservedAt)
	if err != nil || moved.ReviewDigest() != plan.ReviewDigest() {
		t.Fatal("same verified input and host did not reproduce the review")
	}
	other := b
	other.ObservationNonce = strings.Repeat("f", 64)
	fresh, err := FreezeVerifiedBridgeDependencyPlan(in, other, b.ObservedAt)
	if err != nil || fresh.ReviewDigest() == plan.ReviewDigest() {
		t.Fatal("a different inspection did not bind a different review")
	}
	raw, digest = verifiedBridgeDocument(t, func(doc map[string]any) {
		doc["packages"].([]map[string]any)[0]["version"] = "2.91-1+deb13u3"
	})
	drifted, err := DecodeVerifiedBridgeDependencyInput(raw, digest, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := FreezeVerifiedBridgeDependencyPlan(drifted, b, b.ObservedAt)
	if err != nil || changed.ReviewDigest() == plan.ReviewDigest() {
		t.Fatal("a different reviewed package did not bind a different review")
	}
}

func TestVerifiedBridgeInputRefusesDriftedOrUnverifiedDocuments(t *testing.T) {
	b := verifiedBridgeBinding(t)
	pkg := func(doc map[string]any) map[string]any { return doc["packages"].([]map[string]any)[0] }
	cases := map[string]func(map[string]any){
		"wrong schema":           func(d map[string]any) { d["schema"] = "protected-guest-debian-inputs-v1" },
		"unknown field":          func(d map[string]any) { d["approved"] = true },
		"snapshot after review":  func(d map[string]any) { d["snapshot"] = "2026-12-04T00:00:00Z" },
		"release after snapshot": func(d map[string]any) { d["release_date"] = "2026-12-03T01:00:00Z" },
		"fractional time":        func(d map[string]any) { d["reference_time"] = "2026-12-03T00:05:00.000Z" },
		"offset time":            func(d map[string]any) { d["reference_time"] = "2026-12-03T01:05:00+01:00" },
		"expired at reference":   func(d map[string]any) { d["valid_until"] = "2026-12-02T00:00:00Z" },
		"expired at decode":      func(d map[string]any) { d["valid_until"] = "2026-12-03T06:00:00Z" },
		"no signers":             func(d map[string]any) { d["verified_signer_fingerprints"] = []string{} },
		"duplicate signers": func(d map[string]any) {
			d["verified_signer_fingerprints"] = []string{strings.Repeat("A", 40), strings.Repeat("A", 40)}
		},
		"lowercase signer": func(d map[string]any) { d["verified_signer_fingerprints"] = []string{strings.Repeat("a", 40)} },
		"zero signer":      func(d map[string]any) { d["verified_signer_fingerprints"] = []string{strings.Repeat("0", 40)} },
		"no packages":      func(d map[string]any) { d["packages"] = []map[string]any{} },
		"extra package": func(d map[string]any) {
			d["packages"] = append(d["packages"].([]map[string]any), map[string]any{"name": "libidn12"})
		},
		"service package":      func(d map[string]any) { pkg(d)["name"] = "dnsmasq" },
		"foreign architecture": func(d map[string]any) { pkg(d)["architecture"] = "arm64" },
		"invalid version":      func(d map[string]any) { pkg(d)["version"] = "1:2:2.0" },
		"zero size":            func(d map[string]any) { pkg(d)["size"] = 0 },
		"fractional size":      func(d map[string]any) { pkg(d)["size"] = 40.5 },
		"oversized package":    func(d map[string]any) { pkg(d)["size"] = (64 << 20) + 1 },
		"noncanonical payload": func(d map[string]any) { pkg(d)["sha256"] = strings.Repeat("A", 64) },
		"zero release pin":     func(d map[string]any) { pkg(d)["release_sha256"] = strings.Repeat("0", 64) },
		"unapproved suite":     func(d map[string]any) { pkg(d)["suite"] = "stable" },
		"escaping filename":    func(d map[string]any) { pkg(d)["filename"] = "pool/main/d/../../dnsmasq-base_2.91-1+deb13u2_amd64.deb" },
		"wrong filename suffix": func(d map[string]any) {
			pkg(d)["filename"] = "pool/main/d/dnsmasq/dnsmasq-base_2.91-1+deb13u2_arm64.deb"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			raw, digest := verifiedBridgeDocument(t, mutate)
			if _, err := DecodeVerifiedBridgeDependencyInput(raw, digest, b.ObservedAt); !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("accepted drifted document: %v", err)
			}
		})
	}
}

func TestVerifiedBridgeInputRefusesUnpinnedOrMalformedBytes(t *testing.T) {
	b := verifiedBridgeBinding(t)
	raw, digest := verifiedBridgeDocument(t, nil)
	tampered := replaceOnce(raw, []byte(`"architecture":"amd64"`), []byte(`"architecture":"amd64","architecture":"amd64"`))
	trailing := append(append([]byte{}, raw...), ' ', '{', '}')
	for name, tc := range map[string]struct {
		raw    []byte
		digest string
	}{
		"unpinned digest":    {raw, strings.Repeat("0", 64)},
		"malformed digest":   {raw, "not-a-digest"},
		"mismatched digest":  {raw, strings.Repeat("f", 64)},
		"tampered bytes":     {replaceOnce(raw, []byte("2.91-1+deb13u2"), []byte("2.91-1+deb13u9")), digest},
		"duplicate field":    {tampered, func() string { sum := sha256.Sum256(tampered); return hex.EncodeToString(sum[:]) }()},
		"trailing data":      {trailing, func() string { sum := sha256.Sum256(trailing); return hex.EncodeToString(sum[:]) }()},
		"oversized document": {append(append([]byte{}, raw...), repeatBytes(' ', verifiedBridgeInputMaxBytes)...), digest},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeVerifiedBridgeDependencyInput(tc.raw, tc.digest, b.ObservedAt); !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("accepted unpinned or malformed document: %v", err)
			}
		})
	}
}

func TestVerifiedBridgeFreezeRefusesChangedHostOrStaleWindow(t *testing.T) {
	b := verifiedBridgeBinding(t)
	raw, digest := verifiedBridgeDocument(t, nil)
	in, err := DecodeVerifiedBridgeDependencyInput(raw, digest, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*VerifiedBridgeBinding){
		"changed native architecture": func(v *VerifiedBridgeBinding) { v.NativeArchitecture = "arm64" },
		"daemon not in bridge state":  func(v *VerifiedBridgeBinding) { v.Daemon.State = "configured" },
		"inspection before release": func(v *VerifiedBridgeBinding) {
			v.ObservedAt = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
			v.ExpiresAt = v.ObservedAt.Add(5 * time.Minute)
		},
		"stale inspection window": func(v *VerifiedBridgeBinding) { v.ExpiresAt = v.ObservedAt },
		"inventory role target":   func(v *VerifiedBridgeBinding) { v.Target.User = "garm-inventory" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			change(&changed)
			if _, err := FreezeVerifiedBridgeDependencyPlan(in, changed, b.ObservedAt); !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("froze a plan for a changed host or stale window: %v", err)
			}
		})
	}
	expiring, expiringDigest := verifiedBridgeDocument(t, func(doc map[string]any) {
		doc["valid_until"] = "2026-12-03T06:35:00Z"
	})
	limited, err := DecodeVerifiedBridgeDependencyInput(expiring, expiringDigest, b.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FreezeVerifiedBridgeDependencyPlan(limited, b, b.ObservedAt); !errors.Is(err, ErrVerifiedBridgeInput) {
		t.Fatal("froze a review window outliving the authenticated suite expiry")
	}
}

func replaceOnce(raw, old, replacement []byte) []byte {
	i := strings.Index(string(raw), string(old))
	if i < 0 {
		return raw
	}
	out := append([]byte{}, raw[:i]...)
	out = append(out, replacement...)
	return append(out, raw[i+len(old):]...)
}

func repeatBytes(c byte, n int) []byte {
	return []byte(strings.Repeat(string(c), n))
}
