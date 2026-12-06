//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const bridgePrerequisiteWorkerProtocol = "garm-dpkg-qualified-prerequisite/v2"
const bridgePrerequisiteWorkerLimit = 4 << 10
const bridgePrerequisiteWorkerMaxAge = 30 * time.Second

var ErrBridgePrerequisiteEvidence = errors.New("qualified bridge prerequisite evidence unavailable")

// BridgePrerequisiteWorkerTrust belongs in protected deployment configuration,
// never in a request. The independent witness signs only a suitably isolated,
// exact reviewed worker's held and positively reaped diagnostic. The capsule
// and producer must themselves be commissioned; this consumer does not infer
// their qualification from a success bit or construct a signing key.
type BridgePrerequisiteWorkerTrust struct {
	PublicKey             ed25519.PublicKey
	MachineIDSHA256       string
	WorkerSourceCommit    string
	WorkerArtifactSHA256  string
	WorkerIsolationSHA256 string
	ExpiresAt             time.Time
}

// BridgePrerequisiteWorkerStatement is only the witness wire schema. A value
// never authenticates itself. The witness places a signature over the exact
// canonical JSON statement, prefixed by the protocol and a NUL byte, only
// after it verified containment, the held sources and the direct child exit.
type BridgePrerequisiteWorkerStatement struct {
	Protocol              string             `json:"protocol"`
	HostSHA256            string             `json:"host_sha256"`
	MachineIDSHA256       string             `json:"machine_id_sha256"`
	ObservationNonce      string             `json:"observation_nonce"`
	InputSHA256           string             `json:"input_sha256"`
	ArchiveSHA256         string             `json:"archive_sha256"`
	WorkerSourceCommit    string             `json:"worker_source_commit"`
	WorkerArtifactSHA256  string             `json:"worker_artifact_sha256"`
	WorkerIsolationSHA256 string             `json:"worker_isolation_sha256"`
	NativeArchitecture    string             `json:"native_architecture"`
	StatusSHA256          string             `json:"status_sha256"`
	State                 BridgePackageState `json:"state"`
	InstalledVersion      string             `json:"installed_version"`
	StartedUnixMS         int64              `json:"started_unix_ms"`
	ReapedUnixMS          int64              `json:"reaped_unix_ms"`
	ExpiresUnixMS         int64              `json:"expires_unix_ms"`
}

type bridgePrerequisiteWorkerEnvelope struct {
	Statement BridgePrerequisiteWorkerStatement `json:"statement"`
	Signature []byte                            `json:"signature"`
}

// PrerequisiteHostSHA256 binds the host, SSH/admin keys, recipe, daemon,
// native architecture and unique observation. This is routing data for an
// independently authenticated witness, not proof of package state.
func (r BridgeDependencyReview) PrerequisiteHostSHA256(now time.Time) (string, bool) {
	if !r.current(now) {
		return "", false
	}
	raw, err := json.Marshal(r.host)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), true
}

// BridgePrerequisiteEvidence is immutable, short-lived review evidence. It
// does not hold apt's locks, install anything, permit a retry or authorize
// enrollment. Zero values cannot freeze a plan. No JSON import can create it.
type BridgePrerequisiteEvidence struct {
	review          BridgeDependencyReview
	packageRow      BridgeDependencyPackage
	acceptedAt      time.Time
	observedAt      time.Time
	expiresAt       time.Time
	machineIDSHA256 string
	statusSHA256    string
	witnessSHA256   string
}

func (e BridgePrerequisiteEvidence) Current(now time.Time) bool {
	return e.review.current(now) && bridgeReviewTimeWithin(now, e.acceptedAt, e.expiresAt) &&
		bridgeCanonicalSHA256(e.machineIDSHA256) && bridgeCanonicalSHA256(e.statusSHA256) && bridgeCanonicalSHA256(e.witnessSHA256)
}

func (e BridgePrerequisiteEvidence) InputSHA256() string              { return e.review.input.DocumentSHA256() }
func (e BridgePrerequisiteEvidence) MachineIDSHA256() string          { return e.machineIDSHA256 }
func (e BridgePrerequisiteEvidence) StatusSHA256() string             { return e.statusSHA256 }
func (e BridgePrerequisiteEvidence) WitnessSHA256() string            { return e.witnessSHA256 }
func (e BridgePrerequisiteEvidence) Package() BridgeDependencyPackage { return e.packageRow }
func (e BridgePrerequisiteEvidence) ExpiresAt() time.Time             { return e.expiresAt }

// VerifyBridgePrerequisiteEvidence checks the exact witness and sealed local
// archive within the original authenticated review; expiry, foreign/non-root
// archive paths, changed bytes, and withheld qualification all refuse. Before
// applying later, the configured install owner must restore the same physical
// bindings, locks and archive custody within an independent one-shot scope.
func VerifyBridgePrerequisiteEvidence(ctx context.Context, review BridgeDependencyReview, archivePath string, signedWorker []byte, trust BridgePrerequisiteWorkerTrust) (BridgePrerequisiteEvidence, error) {
	return verifyBridgePrerequisiteEvidenceAt(ctx, review, archivePath, signedWorker, trust, time.Now)
}

func verifyBridgePrerequisiteEvidenceAt(ctx context.Context, review BridgeDependencyReview, archivePath string, signedWorker []byte, trust BridgePrerequisiteWorkerTrust, clock func() time.Time) (BridgePrerequisiteEvidence, error) {
	var none BridgePrerequisiteEvidence
	if ctx == nil || ctx.Err() != nil || clock == nil || len(signedWorker) == 0 || len(signedWorker) > bridgePrerequisiteWorkerLimit ||
		len(trust.PublicKey) != ed25519.PublicKeySize || bytes.Equal(trust.PublicKey, make([]byte, ed25519.PublicKeySize)) ||
		!bridgeDPKGWorkerSourceCommit(trust.WorkerSourceCommit) ||
		!bridgeCanonicalSHA256(trust.WorkerArtifactSHA256) || !bridgeCanonicalSHA256(trust.WorkerIsolationSHA256) ||
		!bridgeCanonicalSHA256(trust.MachineIDSHA256) {
		return none, ErrBridgePrerequisiteEvidence
	}
	start := clock()
	host, ok := review.PrerequisiteHostSHA256(start)
	if !ok || !start.Before(trust.ExpiresAt) {
		return none, ErrBridgePrerequisiteEvidence
	}
	var wire bridgePrerequisiteWorkerEnvelope
	if json.Unmarshal(signedWorker, &wire) != nil || len(wire.Signature) != ed25519.SignatureSize {
		return none, ErrBridgePrerequisiteEvidence
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, signedWorker) {
		return none, ErrBridgePrerequisiteEvidence
	}
	s := wire.Statement
	statement, err := json.Marshal(s)
	if err != nil || !ed25519.Verify(trust.PublicKey, append([]byte(bridgePrerequisiteWorkerProtocol+"\x00"), statement...), wire.Signature) {
		return none, ErrBridgePrerequisiteEvidence
	}
	p := review.input.Package()
	if s.Protocol != bridgePrerequisiteWorkerProtocol || s.HostSHA256 != host || s.MachineIDSHA256 != trust.MachineIDSHA256 ||
		s.ObservationNonce != review.host.ObservationNonce || s.InputSHA256 != review.input.DocumentSHA256() || s.ArchiveSHA256 != p.SHA256 ||
		s.WorkerSourceCommit != trust.WorkerSourceCommit || s.WorkerArtifactSHA256 != trust.WorkerArtifactSHA256 ||
		s.WorkerIsolationSHA256 != trust.WorkerIsolationSHA256 || s.NativeArchitecture != review.host.NativeArchitecture ||
		!bridgeCanonicalSHA256(s.StatusSHA256) || s.StartedUnixMS <= 0 || s.ReapedUnixMS <= s.StartedUnixMS ||
		s.ExpiresUnixMS <= s.ReapedUnixMS {
		return none, ErrBridgePrerequisiteEvidence
	}
	// The entire proved observation must start within the original review;
	// check rounded milliseconds explicitly instead of rounding now upward.
	began, reaped, expires := time.UnixMilli(s.StartedUnixMS), time.UnixMilli(s.ReapedUnixMS), time.UnixMilli(s.ExpiresUnixMS)
	if began.Before(review.start.Round(0)) || reaped.After(start.Round(0)) || !start.Before(expires) ||
		expires.Sub(began) > bridgePrerequisiteWorkerMaxAge || expires.After(review.expiry) || expires.After(trust.ExpiresAt) {
		return none, ErrBridgePrerequisiteEvidence
	}
	row := BridgeDependencyPackage{Name: p.Name, Architecture: p.Architecture, Before: s.State, BeforeVersion: s.InstalledVersion,
		Version: p.Version, Archive: DebianBridgeArchivePin{Suite: p.Suite, ReleaseSHA256: p.ReleaseSHA256, IndexSHA256: p.IndexSHA256, ArchiveSHA256: p.SHA256}}
	switch {
	case s.State == BridgePackageAbsent && s.InstalledVersion == "":
		row.Action = BridgePackageInstall
	case s.State == BridgePackageInstalled && s.InstalledVersion == p.Version:
		// Diagnostic only: a pristine-missing target cannot be repaired or
		// reinstalled from an apparently already-installed package.
		row.Action = BridgePackageKeep
		row.Archive = DebianBridgeArchivePin{}
	default:
		return none, ErrBridgePrerequisiteEvidence
	}
	// Do not trust the old UI preview boolean. Restage and measure the exact
	// owner-only archive anew before handing the review witness back.
	scope, cancel := context.WithTimeout(ctx, expires.Sub(start))
	defer cancel()
	if !review.verifyLocalArchiveAt(scope, archivePath, clock).archiveVerified {
		return none, ErrBridgePrerequisiteEvidence
	}
	witnessSHA := sha256.Sum256(canonical)
	out := BridgePrerequisiteEvidence{review: review, packageRow: row, acceptedAt: start, observedAt: reaped, expiresAt: expires,
		machineIDSHA256: s.MachineIDSHA256, statusSHA256: s.StatusSHA256, witnessSHA256: hex.EncodeToString(witnessSHA[:])}
	if scope.Err() != nil || !out.Current(clock()) {
		return none, ErrBridgePrerequisiteEvidence
	}
	return out, nil
}

// FreezePlan prepares the exact one-package review. It does not authorize
// applying even this plan. In particular, package-manager locks have been
// released and mutable state must be revalidated by the privileged owner.
func (e BridgePrerequisiteEvidence) FreezePlan(target Target, now time.Time) (BridgeDependencyPlan, error) {
	if !e.Current(now) || e.packageRow.Action != BridgePackageInstall {
		return BridgeDependencyPlan{}, ErrBridgePrerequisiteEvidence
	}
	h := e.review.host
	key, err := hostbootstrap.PublicKey(target.HostKey)
	if err != nil || !target.Valid() || target.Address != h.Target.Address || target.Port != h.Target.Port ||
		target.User != h.Target.AdminUser || target.AdminFingerprint != h.Target.AdminKeyFingerprint ||
		ssh.FingerprintSHA256(key) != h.Target.HostKeyFingerprint {
		return BridgeDependencyPlan{}, ErrBridgePrerequisiteEvidence
	}
	plan, err := FreezeBridgeDependencyPlan(BridgeDependencyPlanInput{TargetID: h.Target.ID, Target: target,
		RecipeSHA256: h.RecipeSHA256, ObservationNonce: h.ObservationNonce, Daemon: h.Daemon, NativeArchitecture: h.NativeArchitecture,
		ObservedAt: e.observedAt, ExpiresAt: e.expiresAt, Packages: []BridgeDependencyPackage{e.packageRow}}, now)
	if err != nil {
		return BridgeDependencyPlan{}, err
	}
	var canonical bridgeDependencyCanonical
	if json.Unmarshal([]byte(plan.body), &canonical) != nil {
		return BridgeDependencyPlan{}, ErrBridgePrerequisiteEvidence
	}
	raw, err := json.Marshal(struct {
		bridgeDependencyCanonical
		VerifiedInputSHA256 string `json:"verified_input_sha256"`
		PackageStateSHA256  string `json:"package_state_sha256"`
		WitnessSHA256       string `json:"worker_witness_sha256"`
	}{canonical, e.InputSHA256(), e.StatusSHA256(), e.WitnessSHA256()})
	if err != nil {
		return BridgeDependencyPlan{}, ErrBridgePrerequisiteEvidence
	}
	sum := sha256.Sum256(raw)
	plan.body, plan.digest = string(raw), hex.EncodeToString(sum[:])
	return plan, nil
}
