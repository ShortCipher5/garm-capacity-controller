package incussetup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
// grants no permission to install.
type VerifiedBridgeDependencyInput struct {
	Architecture   string
	Snapshot       time.Time
	ReferenceTime  time.Time
	ReleaseDate    time.Time
	ValidUntil     *time.Time
	Signers        []string
	Package        VerifiedBridgePackage
	documentSHA256 string
}

// DocumentSHA256 returns the pinned digest of the exact decoded document
// bytes, for journals that must name the reviewed evidence.
func (in VerifiedBridgeDependencyInput) DocumentSHA256() string { return in.documentSHA256 }

// DecodeVerifiedBridgeDependencyInput strictly decodes the exact reviewed
// document bytes against their independently pinned SHA-256. Unknown fields,
// duplicate fields, trailing data, noncanonical pins, foreign suites or
// architectures, extra packages and expired validity are all refused.
func DecodeVerifiedBridgeDependencyInput(raw []byte, expectedSHA256 string, now time.Time) (VerifiedBridgeDependencyInput, error) {
	var out VerifiedBridgeDependencyInput
	if !bridgeCanonicalSHA256(expectedSHA256) || len(raw) == 0 || len(raw) > verifiedBridgeInputMaxBytes || !uniqueJSONFields(raw) {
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
	var validUntil *time.Time
	if wire.ValidUntil != nil {
		expiry, ok := bridgeInputTime(*wire.ValidUntil)
		if !ok {
			return out, ErrVerifiedBridgeInput
		}
		validUntil = &expiry
	}
	out = VerifiedBridgeDependencyInput{
		Architecture: wire.Architecture, Snapshot: snapshot, ReferenceTime: reference,
		ReleaseDate: release, ValidUntil: validUntil, Signers: wire.Signers,
		Package: wire.Packages[0], documentSHA256: expectedSHA256,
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
	if !nativePackageArchitecture(in.Architecture) || in.Snapshot.IsZero() || in.ReferenceTime.IsZero() || in.ReleaseDate.IsZero() {
		return false
	}
	if in.ReleaseDate.After(in.Snapshot) || in.ReleaseDate.After(in.ReferenceTime) || in.Snapshot.After(in.ReferenceTime) {
		return false
	}
	if in.ValidUntil != nil && (!in.ReferenceTime.Before(*in.ValidUntil) || !now.Before(*in.ValidUntil)) {
		return false
	}
	if len(in.Signers) == 0 || len(in.Signers) > 16 {
		return false
	}
	seen := make(map[string]bool, len(in.Signers))
	for _, signer := range in.Signers {
		if !bridgeSignerFingerprint.MatchString(signer) || signer == strings.Repeat("0", 40) || seen[signer] {
			return false
		}
		seen[signer] = true
	}
	p := in.Package
	if p.Name != bridgeDependencyPlanRoot || p.Architecture != in.Architecture || !bridgeDebianVersion(p.Version) {
		return false
	}
	if p.Size <= 0 || p.Size > verifiedBridgePackageMaxSize {
		return false
	}
	if !bridgePackageFilenameChars.MatchString(p.Filename) || strings.Contains(p.Filename, "..") ||
		!strings.HasSuffix(p.Filename, "_"+p.Architecture+".deb") {
		return false
	}
	return bridgeArchivePin(DebianBridgeArchivePin{
		Suite: p.Suite, ReleaseSHA256: p.ReleaseSHA256, IndexSHA256: p.IndexSHA256, ArchiveSHA256: p.SHA256,
	})
}

// VerifiedBridgeBinding is the exact freshly inspected host the verified
// input is frozen against. Daemon and nonce come from the authenticated
// SSH inspection of the bridge-prerequisite state; the review window is the
// caller's short wall-clock approval lifetime.
type VerifiedBridgeBinding struct {
	TargetID           string
	Target             Target
	Daemon             BridgeDaemonObservation
	ObservationNonce   string
	NativeArchitecture string
	ObservedAt         time.Time
	ExpiresAt          time.Time
}

// FreezeVerifiedBridgeDependencyPlan binds one verified bridge prerequisite
// to the exact inspected host and freezes the review plan. A changed host or
// architecture, a stale inspection or metadata window, or any package row
// other than the reviewed absent-to-install root is refused; initialization
// and enrollment stay separate operations.
func FreezeVerifiedBridgeDependencyPlan(in VerifiedBridgeDependencyInput, b VerifiedBridgeBinding, now time.Time) (BridgeDependencyPlan, error) {
	var empty BridgeDependencyPlan
	if !in.valid(now) || b.NativeArchitecture != in.Architecture || b.ObservedAt.Before(in.ReleaseDate) ||
		(in.ValidUntil != nil && b.ExpiresAt.After(*in.ValidUntil)) {
		return empty, ErrVerifiedBridgeInput
	}
	plan, err := FreezeBridgeDependencyPlan(BridgeDependencyPlanInput{
		TargetID: b.TargetID, Target: b.Target, RecipeSHA256: RecipeHash(),
		ObservationNonce: b.ObservationNonce, Daemon: b.Daemon,
		NativeArchitecture: b.NativeArchitecture, ObservedAt: b.ObservedAt, ExpiresAt: b.ExpiresAt,
		Packages: []BridgeDependencyPackage{{
			Name: in.Package.Name, Architecture: in.Package.Architecture,
			Before: BridgePackageAbsent, Action: BridgePackageInstall, Version: in.Package.Version,
			Archive: DebianBridgeArchivePin{
				Suite: in.Package.Suite, ReleaseSHA256: in.Package.ReleaseSHA256,
				IndexSHA256: in.Package.IndexSHA256, ArchiveSHA256: in.Package.SHA256,
			},
		}},
	}, now)
	if err != nil {
		return empty, ErrVerifiedBridgeInput
	}
	return plan, nil
}

// uniqueJSONFields rejects duplicate object keys at any depth, mirroring the
// admin API's strict JSON boundary for operator-supplied documents.
func uniqueJSONFields(body []byte) bool {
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
