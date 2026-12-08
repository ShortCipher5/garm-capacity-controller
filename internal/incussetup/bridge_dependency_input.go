package incussetup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	verifiedBridgeInputSchema    = "incus-bridge-dependency-input/v1"
	verifiedBridgeInputMaxBytes  = 16384
	verifiedBridgePackageMaxSize = 64 << 20
	verifiedBridgeTimeLayout     = "2006-01-02T15:04:05Z"
)

var (
	ErrVerifiedBridgeInput     = errors.New("invalid, stale or unbound verified Incus bridge dependency input")
	bridgeSignerFingerprint    = regexp.MustCompile(`^[0-9A-F]{40}$`)
	bridgePackageFilenameChars = regexp.MustCompile(`^[A-Za-z0-9+./_~-]{1,512}$`)
)

// VerifiedBridgePackage is the one authenticated binary row selected by the
// offline reviewed lock: its exact version, architecture, filename, size and
// payload SHA-256, plus the authenticated Release and Packages index pins of
// its approved suite. These pins describe reviewed metadata; they cannot
// themselves authenticate a signature, an archive or a signer.
type VerifiedBridgePackage struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Architecture  string `json:"architecture"`
	Filename      string `json:"filename"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	Suite         string `json:"suite"`
	ReleaseSHA256 string `json:"release_sha256"`
	IndexSHA256   string `json:"index_sha256"`
}

// VerifiedBridgeDependencyInput is the decoded verified bridge prerequisite
// document produced by the offline evidence pipeline. Its authority comes
// only from the independently pinned document SHA-256 supplied by the caller,
// exactly like the reviewed lock bytes it was derived from; decoding here
// establishes shape, window and consistency, never authenticity, and it
// grants no permission to install. The caller must supply a pin obtained
// independently of the input bytes. A zero value is not decoded evidence.
type VerifiedBridgeDependencyInput struct {
	architecture   string
	snapshot       time.Time
	referenceTime  time.Time
	releaseDate    time.Time
	validUntil     time.Time
	signers        []string
	pkg            VerifiedBridgePackage
	documentSHA256 string
}

// DocumentSHA256 returns the pinned digest of the exact decoded document
// bytes, for journals that must name the reviewed evidence.
func (in VerifiedBridgeDependencyInput) DocumentSHA256() string { return in.documentSHA256 }

// Package returns the exact decoded row by value, never mutable backing data.
func (in VerifiedBridgeDependencyInput) Package() VerifiedBridgePackage { return in.pkg }

// ValidUntil returns the suite cutoff when the signed evidence contains it.
func (in VerifiedBridgeDependencyInput) ValidUntil() (time.Time, bool) {
	return in.validUntil, !in.validUntil.IsZero()
}

// Signers returns a copy of the fingerprints named in the reviewed document.
// It does not authenticate the signers independently.
func (in VerifiedBridgeDependencyInput) Signers() []string {
	return append([]string(nil), in.signers...)
}

// DecodeVerifiedBridgeDependencyInput strictly decodes the exact reviewed
// document bytes against their independently pinned SHA-256. Unknown fields,
// duplicate fields, trailing data, noncanonical pins, foreign suites or
// architectures, extra packages and expired validity are all refused.
func DecodeVerifiedBridgeDependencyInput(raw []byte, expectedSHA256 string, now time.Time) (VerifiedBridgeDependencyInput, error) {
	var out VerifiedBridgeDependencyInput
	if !bridgeCanonicalSHA256(expectedSHA256) || len(raw) == 0 || len(raw) > verifiedBridgeInputMaxBytes || !uniqueBridgeInputJSONFields(raw) || !exactBridgeInputFields(raw) {
		return out, ErrVerifiedBridgeInput
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expectedSHA256 {
		return out, ErrVerifiedBridgeInput
	}
	var wire struct {
		Schema        string                  `json:"schema"`
		Architecture  string                  `json:"architecture"`
		Snapshot      string                  `json:"snapshot"`
		ReferenceTime string                  `json:"reference_time"`
		ReleaseDate   string                  `json:"release_date"`
		ValidUntil    *string                 `json:"valid_until"`
		Signers       []string                `json:"verified_signer_fingerprints"`
		Packages      []VerifiedBridgePackage `json:"packages"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&wire) != nil || dec.Decode(new(any)) != io.EOF || wire.Schema != verifiedBridgeInputSchema || len(wire.Packages) != 1 {
		return out, ErrVerifiedBridgeInput
	}
	snapshot, ok := bridgeInputTime(wire.Snapshot)
	if !ok {
		return out, ErrVerifiedBridgeInput
	}
	reference, ok := bridgeInputTime(wire.ReferenceTime)
	if !ok {
		return out, ErrVerifiedBridgeInput
	}
	release, ok := bridgeInputTime(wire.ReleaseDate)
	if !ok {
		return out, ErrVerifiedBridgeInput
	}
	var validUntil time.Time
	if wire.ValidUntil != nil {
		expiry, ok := bridgeInputTime(*wire.ValidUntil)
		if !ok || expiry.IsZero() {
			return out, ErrVerifiedBridgeInput
		}
		validUntil = expiry
	}
	out = VerifiedBridgeDependencyInput{
		architecture: wire.Architecture, snapshot: snapshot, referenceTime: reference,
		releaseDate: release, validUntil: validUntil, signers: wire.Signers,
		pkg: wire.Packages[0], documentSHA256: expectedSHA256,
	}
	if !out.valid(now) {
		return VerifiedBridgeDependencyInput{}, ErrVerifiedBridgeInput
	}
	return out, nil
}

func bridgeInputTime(s string) (time.Time, bool) {
	t, err := time.Parse(verifiedBridgeTimeLayout, s)
	if err != nil || t.Format(verifiedBridgeTimeLayout) != s {
		return time.Time{}, false
	}
	return t, true
}

func (in VerifiedBridgeDependencyInput) valid(now time.Time) bool {
	if !bridgeInputNativeArchitecture(in.architecture) || in.snapshot.IsZero() || in.referenceTime.IsZero() || in.releaseDate.IsZero() {
		return false
	}
	if now.IsZero() || in.referenceTime.After(now) || in.releaseDate.After(in.snapshot) || in.releaseDate.After(in.referenceTime) || in.snapshot.After(in.referenceTime) {
		return false
	}
	if !in.validUntil.IsZero() && (!in.referenceTime.Before(in.validUntil) || !now.Before(in.validUntil)) {
		return false
	}
	if len(in.signers) == 0 || len(in.signers) > 16 {
		return false
	}
	seen := make(map[string]bool, len(in.signers))
	for _, signer := range in.signers {
		if !bridgeSignerFingerprint.MatchString(signer) || signer == strings.Repeat("0", 40) || seen[signer] {
			return false
		}
		seen[signer] = true
	}
	p := in.pkg
	if p.Name != bridgeDependencyPlanRoot || p.Architecture != in.architecture || !bridgeDebianVersion(p.Version) {
		return false
	}
	if !bridgeCanonicalSHA256(in.documentSHA256) || p.Size <= 0 || p.Size > verifiedBridgePackageMaxSize {
		return false
	}
	if !strings.HasPrefix(p.Filename, "pool/") || path.Clean(p.Filename) != p.Filename ||
		!bridgePackageFilenameChars.MatchString(p.Filename) || strings.Contains(p.Filename, "..") ||
		!strings.HasSuffix(p.Filename, "_"+p.Architecture+".deb") {
		return false
	}
	return bridgeArchivePin(DebianBridgeArchivePin{
		Suite: p.Suite, ReleaseSHA256: p.ReleaseSHA256, IndexSHA256: p.IndexSHA256, ArchiveSHA256: p.SHA256,
	})
}

func bridgeInputNativeArchitecture(a string) bool {
	switch a {
	case "all", "any", "native", "source":
		return false
	}
	return bridgeArchitecturePattern.MatchString(a)
}

// Require exact wire spelling: encoding/json matches struct tags
// case-insensitively, even with DisallowUnknownFields enabled.
func exactBridgeInputFields(raw []byte) bool {
	exact := func(object map[string]json.RawMessage, keys ...string) bool {
		if len(object) != len(keys) {
			return false
		}
		for _, key := range keys {
			if _, ok := object[key]; !ok {
				return false
			}
		}
		return true
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil || !exact(document, "schema", "architecture",
		"snapshot", "reference_time", "release_date", "valid_until", "verified_signer_fingerprints", "packages") {
		return false
	}
	var packages []map[string]json.RawMessage
	return json.Unmarshal(document["packages"], &packages) == nil && len(packages) == 1 &&
		exact(packages[0], "name", "version", "architecture", "filename", "size", "sha256",
			"suite", "release_sha256", "index_sha256")
}

// uniqueBridgeInputJSONFields rejects duplicate object keys at any depth, mirroring the
// admin API's strict JSON boundary for operator-supplied documents.
func uniqueBridgeInputJSONFields(body []byte) bool {
	if !utf8.Valid(body) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	var consume func(depth int) bool
	consume = func(depth int) bool {
		if depth > 8 {
			return false
		}
		token, err := d.Token()
		if err != nil {
			return false
		}
		if token == nil {
			return true // JSON null is a valid scalar value here.
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				token, err := d.Token()
				key, ok := token.(string)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !consume(depth + 1) {
					return false
				}
			}
		case '[':
			for d.More() {
				if !consume(depth + 1) {
					return false
				}
			}
		}
		_, err = d.Token()
		return err == nil
	}
	return consume(0) && d.Decode(new(any)) == io.EOF
}
