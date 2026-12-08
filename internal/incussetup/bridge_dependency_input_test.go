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

func verifiedBridgeNow() time.Time {
	return time.Date(2026, 12, 3, 6, 30, 0, 0, time.UTC)
}

func TestVerifiedBridgeInputRetainsOnlyReviewedEvidence(t *testing.T) {
	raw, digest := verifiedBridgeDocument(t, nil)
	in, err := DecodeVerifiedBridgeDependencyInput(raw, digest, verifiedBridgeNow())
	if err != nil || in.DocumentSHA256() != digest || in.Package().Suite != "trixie" {
		t.Fatalf("valid document refused: %v", err)
	}
	if _, ok := in.ValidUntil(); ok {
		t.Fatal("stable evidence unexpectedly acquired a suite expiry")
	}

	row, signers := in.Package(), in.Signers()
	row.Version = "9.99"
	signers[0] = "changed"
	raw[0] = '['
	if row.Version == in.Package().Version || in.Package().Version != "2.91-1+deb13u2" || in.Signers()[0] != strings.Repeat("A", 40) ||
		in.DocumentSHA256() != digest {
		t.Fatal("caller modified decoded evidence without repeating exact pin check")
	}
	var zero VerifiedBridgeDependencyInput
	if err := json.Unmarshal([]byte(`{"DocumentSHA256":"abc","Package":{"name":"dnsmasq-base"}}`), &zero); err != nil ||
		zero.DocumentSHA256() != "" || zero.Package() != (VerifiedBridgePackage{}) || len(zero.Signers()) != 0 {
		t.Fatal("public JSON manufactured decoded evidence")
	}

	expiring, pin := verifiedBridgeDocument(t, func(d map[string]any) { d["valid_until"] = "2026-12-03T06:35:00Z" })
	withExpiry, err := DecodeVerifiedBridgeDependencyInput(expiring, pin, verifiedBridgeNow())
	until, ok := withExpiry.ValidUntil()
	if err != nil || !ok || !until.Equal(verifiedBridgeNow().Add(5*time.Minute)) {
		t.Fatalf("suite expiry not retained: %v %v", until, err)
	}
}

func TestVerifiedBridgeInputRefusesDriftedOrUnverifiedDocuments(t *testing.T) {
	now := verifiedBridgeNow()
	pkg := func(doc map[string]any) map[string]any { return doc["packages"].([]map[string]any)[0] }
	cases := map[string]func(map[string]any){
		"wrong schema":            func(d map[string]any) { d["schema"] = "protected-guest-debian-inputs-v1" },
		"unknown field":           func(d map[string]any) { d["approved"] = true },
		"case-folded alias":       func(d map[string]any) { d["Architecture"] = d["architecture"]; delete(d, "architecture") },
		"missing explicit expiry": func(d map[string]any) { delete(d, "valid_until") },
		"future reference":        func(d map[string]any) { d["reference_time"] = "2026-12-03T07:00:00Z" },
		"snapshot after review":   func(d map[string]any) { d["snapshot"] = "2026-12-04T00:00:00Z" },
		"release after snapshot":  func(d map[string]any) { d["release_date"] = "2026-12-03T01:00:00Z" },
		"fractional time":         func(d map[string]any) { d["reference_time"] = "2026-12-03T00:05:00.000Z" },
		"offset time":             func(d map[string]any) { d["reference_time"] = "2026-12-03T01:05:00+01:00" },
		"zero expiry":             func(d map[string]any) { d["valid_until"] = "0001-01-01T00:00:00Z" },
		"expired at reference":    func(d map[string]any) { d["valid_until"] = "2026-12-02T00:00:00Z" },
		"expired at decode":       func(d map[string]any) { d["valid_until"] = "2026-12-03T06:00:00Z" },
		"no signers":              func(d map[string]any) { d["verified_signer_fingerprints"] = []string{} },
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
			if _, err := DecodeVerifiedBridgeDependencyInput(raw, digest, now); !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("accepted drifted document: %v", err)
			}
		})
	}
}

func TestVerifiedBridgeInputRefusesUnpinnedOrMalformedBytes(t *testing.T) {
	now := verifiedBridgeNow()
	raw, digest := verifiedBridgeDocument(t, nil)
	tampered := replaceBridgeInputOnce(raw, []byte(`"architecture":"amd64"`), []byte(`"architecture":"amd64","architecture":"amd64"`))
	trailing := append(append([]byte{}, raw...), ' ', '{', '}')
	for name, tc := range map[string]struct {
		raw    []byte
		digest string
	}{
		"unpinned digest":    {raw, strings.Repeat("0", 64)},
		"malformed digest":   {raw, "not-a-digest"},
		"mismatched digest":  {raw, strings.Repeat("f", 64)},
		"tampered bytes":     {replaceBridgeInputOnce(raw, []byte("2.91-1+deb13u2"), []byte("2.91-1+deb13u9")), digest},
		"duplicate field":    {tampered, func() string { sum := sha256.Sum256(tampered); return hex.EncodeToString(sum[:]) }()},
		"trailing data":      {trailing, func() string { sum := sha256.Sum256(trailing); return hex.EncodeToString(sum[:]) }()},
		"oversized document": {append(append([]byte{}, raw...), repeatBridgeInputBytes(' ', verifiedBridgeInputMaxBytes)...), digest},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeVerifiedBridgeDependencyInput(tc.raw, tc.digest, now); !errors.Is(err, ErrVerifiedBridgeInput) {
				t.Fatalf("accepted unpinned or malformed document: %v", err)
			}
		})
	}
}

func replaceBridgeInputOnce(raw, old, replacement []byte) []byte {
	i := strings.Index(string(raw), string(old))
	if i < 0 {
		return raw
	}
	out := append([]byte{}, raw[:i]...)
	out = append(out, replacement...)
	return append(out, raw[i+len(old):]...)
}

func repeatBridgeInputBytes(c byte, n int) []byte {
	return []byte(strings.Repeat(string(c), n))
}
