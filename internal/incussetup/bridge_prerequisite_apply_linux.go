//go:build linux && go1.26

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

const bridgeInstallApprovalProtocol = "garm-bridge-prerequisite-install/approval-v2"
const bridgeInstallArtifactRole = "bridge-prerequisite-installer"
const bridgeInstallArtifactName = "capacity-bridge-install"
const bridgeInstallArtifactProtocol = "garm-bridge-prerequisite-install/worker-v1"

var bridgeInstallOwnerState atomic.Uint32

const bridgeInstallIsolation = "bridge-install/linux-amd64/v1: reviewed static artifact; release pipe; distinct PID/net/mount/IPC/UTS; retained frontend exclusion; fixed sealed package; original child reaped; exact target and clean postcondition"

type BridgePrerequisiteApplyState string

const (
	BridgeApplyRefusedBeforeSpawn    BridgePrerequisiteApplyState = "refused_before_spawn"
	BridgeApplyPossibleEffectHold    BridgePrerequisiteApplyState = "possible_effect_hold"
	BridgeApplyVerifiedFiniteClosure BridgePrerequisiteApplyState = "verified_finite_closure"
)

// BridgePrerequisiteApplyStatement is the exact controller journal intent.
// The pinned controller constructs it only after exact operator confirmation
// and may transmit it only after committing the original signed bytes to its
// durable journal. The target independently spends the same attempt before
// allowing a child to exist. No unsigned draft is executable.
type BridgePrerequisiteApplyStatement struct {
	Protocol            string `json:"protocol"`
	AttemptSHA256       string `json:"attempt_sha256"`
	PlanSHA256          string `json:"plan_sha256"`
	HostSHA256          string `json:"host_sha256"`
	MachineIDSHA256     string `json:"machine_id_sha256"`
	ObservationNonce    string `json:"observation_nonce"`
	VerifiedInputSHA256 string `json:"verified_input_sha256"`
	WorkerWitnessSHA256 string `json:"worker_witness_sha256"`
	BeforeStatusSHA256  string `json:"before_status_sha256"`
	ArchiveSHA256       string `json:"archive_sha256"`
	InstallerSHA256     string `json:"installer_sha256"`
	IsolationSHA256     string `json:"isolation_sha256"`
	ExpiresUnixMS       int64  `json:"expires_unix_ms"`
}

type BridgePrerequisiteApplyApproval struct {
	Statement BridgePrerequisiteApplyStatement `json:"statement"`
	Signature []byte                           `json:"signature"`
}

func (s BridgePrerequisiteApplyStatement) SigningBytes() []byte {
	raw, _ := json.Marshal(s)
	return append([]byte(bridgeInstallApprovalProtocol+"\x00"), raw...)
}

// BridgeDependencyArchivePin identifies one root-owned immutable dependency
// .deb archive provisioned on the target host for bounded prerequisite closure.
type BridgeDependencyArchivePin struct {
	Package      string `json:"package"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
	ArchiveFile  string `json:"archive_file"`
	SHA256       string `json:"sha256"`
}

// BridgePrerequisiteApplyPolicy is protected, independently enrolled local
// deployment configuration. It does not admit arbitrary commands, paths,
// child roles or package names. The journal root is an independently held
// installation identity, never a path or namespace from an HTTP request.
type BridgePrerequisiteApplyPolicy struct {
	LocalTarget             Target
	TargetID                string
	MachineIDSHA256         string
	ApprovalKey             ed25519.PublicKey
	InstallerManifestSHA256 string
	InstallerSourceCommit   string
	InstallerSHA256         string
	IsolationSHA256         string
	JournalDirectory        string
	JournalDevice           uint64
	JournalInode            uint64
	ExpiresAt               time.Time
	// ConfinedManifest and DependencyArchives are loaded and digest-verified
	// exclusively from root-owned commissioning files by RunBridgeTargetOwner.
	ConfinedManifest   *BridgeConfinedEffectManifest `json:"-"`
	DependencyArchives []BoundedBridgePackageArchive `json:"-"`
}

// BridgePrerequisiteApplyResult is authenticated by the target transport.
// Only VerifiedFiniteClosure has a new package status digest and finite
// receipt. A lost reply is always ambiguous until the original owner proves
// disposition; callers must not convert an error to retry approval.
type BridgePrerequisiteApplyResult struct {
	State             BridgePrerequisiteApplyState `json:"state"`
	AttemptSHA256     string                       `json:"attempt_sha256,omitempty"`
	PlanSHA256        string                       `json:"plan_sha256,omitempty"`
	AfterStatusSHA256 string                       `json:"after_status_sha256,omitempty"`
	ClosureSHA256     string                       `json:"closure_sha256,omitempty"`
}

func BridgePrerequisiteInstallIsolationSHA256() string {
	return bridgeWitnessDigest([]byte(bridgeInstallIsolation))
}

// NewApplyStatement constructs only signable data for the controller's
// durable intent. The static target owner performs all verification again.
func (e BridgePrerequisiteEvidence) NewApplyStatement(plan BridgeDependencyPlan, attemptSHA256, installerSHA256, isolationSHA256 string, expires, now time.Time) (BridgePrerequisiteApplyStatement, error) {
	if !e.Current(now) || !plan.Current(now) || !bridgeCanonicalSHA256(attemptSHA256) ||
		!bridgeCanonicalSHA256(installerSHA256) || isolationSHA256 != BridgePrerequisiteInstallIsolationSHA256() ||
		!now.Before(expires) || expires.After(e.expiresAt) || expires.After(plan.expiresAt) ||
		e.Package().Action != BridgePackageInstall {
		return BridgePrerequisiteApplyStatement{}, ErrBridgePrerequisiteEvidence
	}
	host, ok := e.review.PrerequisiteHostSHA256(now)
	if !ok {
		return BridgePrerequisiteApplyStatement{}, ErrBridgePrerequisiteEvidence
	}
	return BridgePrerequisiteApplyStatement{
		Protocol: bridgeInstallApprovalProtocol, AttemptSHA256: attemptSHA256, PlanSHA256: plan.ReviewDigest(),
		HostSHA256: host, MachineIDSHA256: e.MachineIDSHA256(), ObservationNonce: e.review.host.ObservationNonce, VerifiedInputSHA256: e.InputSHA256(),
		WorkerWitnessSHA256: e.WitnessSHA256(), BeforeStatusSHA256: e.StatusSHA256(), ArchiveSHA256: e.Package().Archive.ArchiveSHA256,
		InstallerSHA256: installerSHA256, IsolationSHA256: isolationSHA256, ExpiresUnixMS: expires.UnixMilli(),
	}, nil
}

func bridgeVerifyInstallArtifact(p BridgePrerequisiteApplyPolicy, manifest, image []byte) (bridgeDPKGWorkerArtifact, error) {
	var zero bridgeDPKGWorkerArtifact
	if len(manifest) == 0 || len(manifest) > bridgeDPKGWorkerArtifactManifestMax || len(image) == 0 || len(image) > bridgeDPKGWorkerArtifactMax ||
		!bridgeDPKGWorkerSourceCommit(p.InstallerSourceCommit) || !bridgeCanonicalSHA256(p.InstallerManifestSHA256) ||
		!bridgeCanonicalSHA256(p.InstallerSHA256) {
		return zero, ErrBridgePrerequisiteEvidence
	}
	manifest = bytes.Clone(manifest)
	image = bytes.Clone(image)
	var m bridgeDPKGWorkerArtifactManifest
	if bridgeWitnessDigest(manifest) != p.InstallerManifestSHA256 || json.Unmarshal(manifest, &m) != nil ||
		m.Version != 1 || m.Role != bridgeInstallArtifactRole || m.Name != bridgeInstallArtifactName ||
		m.Platform != "linux/amd64" || m.Protocol != bridgeInstallArtifactProtocol || m.Mode != "0555" ||
		m.SourceCommit != p.InstallerSourceCommit || m.Size != len(image) || m.SHA256 != p.InstallerSHA256 ||
		bridgeWitnessDigest(image) != m.SHA256 || !bridgeDPKGWorkerStaticELF(image) {
		return zero, ErrBridgePrerequisiteEvidence
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(append(canonical, '\n'), manifest) {
		return zero, ErrBridgePrerequisiteEvidence
	}
	return bridgeDPKGWorkerArtifact{manifestSHA256: p.InstallerManifestSHA256, manifest: m, exactBytes: string(image)}, nil
}

// DispatchBridgePrerequisiteInstall is the callable source path for an
// independently commissioned single-package installer. It will not enable
// a host, run stock/ambient dpkg, fetch a package, or choose an executable
// from request data. The target process needs its separately enforced outer
// lifetime/cleanup scope. This function itself changes state only after an
// independently approved plan and locally persisted original attempt.
func DispatchBridgePrerequisiteInstall(ctx context.Context, e BridgePrerequisiteEvidence, plan BridgeDependencyPlan, approve BridgePrerequisiteApplyApproval,
	p BridgePrerequisiteApplyPolicy, installerManifest, installerImage []byte, archivePath string) (BridgePrerequisiteApplyResult, error) {
	if os.Geteuid() != 0 || runtime.GOARCH != "amd64" || ctx == nil || ctx.Err() != nil {
		return BridgePrerequisiteApplyResult{State: BridgeApplyRefusedBeforeSpawn}, ErrBridgePrerequisiteEvidence
	}
	if !bridgeInstallOwnerState.CompareAndSwap(0, 1) {
		return BridgePrerequisiteApplyResult{State: BridgeApplyPossibleEffectHold}, errBridgeInstallOwnerUnconfirmed
	}
	releaseOwner := false
	defer func() {
		if releaseOwner {
			bridgeInstallOwnerState.Store(0)
		} else {
			bridgeInstallOwnerState.Store(2)
		}
	}()
	check := func(scope context.Context) bool {
		return bridgeLocalInstallerHostMatches(scope, e.review.host, p)
	}
	begin := func(scope context.Context, s BridgePrerequisiteApplyStatement) (func(BridgePrerequisiteApplyResult) error, error) {
		return bridgeSpendInstallAttempt(scope, p, s)
	}
	run := func(scope context.Context, req BridgePrerequisiteApplyStatement, artifact bridgeDPKGWorkerArtifact, archive *os.File) (string, bool, error) {
		isolate := &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL,
			Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNS}
		return bridgeLaunchReviewedInstallWithClosure(scope, req, e.Package().Version, artifact, archive, p.ConfinedManifest, p.DependencyArchives, "/var/lib/dpkg", 0, check, isolate, true)
	}
	result, err := dispatchBridgePrerequisiteInstall(ctx, e, plan, approve, p, installerManifest, installerImage, archivePath, check, begin, run)
	releaseOwner = result.State != BridgeApplyPossibleEffectHold && !errors.Is(err, errBridgeInstallOwnerUnconfirmed)
	return result, err
}

func dispatchBridgePrerequisiteInstall(ctx context.Context, e BridgePrerequisiteEvidence, plan BridgeDependencyPlan, approve BridgePrerequisiteApplyApproval,
	p BridgePrerequisiteApplyPolicy, manifest, image []byte, archivePath string,
	check func(context.Context) bool, begin func(context.Context, BridgePrerequisiteApplyStatement) (func(BridgePrerequisiteApplyResult) error, error),
	run func(context.Context, BridgePrerequisiteApplyStatement, bridgeDPKGWorkerArtifact, *os.File) (string, bool, error)) (BridgePrerequisiteApplyResult, error) {
	out := BridgePrerequisiteApplyResult{State: BridgeApplyRefusedBeforeSpawn}
	if ctx == nil || ctx.Err() != nil || len(p.ApprovalKey) != ed25519.PublicKeySize ||
		bytes.Equal(p.ApprovalKey, make([]byte, ed25519.PublicKeySize)) || len(approve.Signature) != ed25519.SignatureSize ||
		check == nil || begin == nil || run == nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	now := time.Now()
	s := approve.Statement
	expires := time.UnixMilli(s.ExpiresUnixMS)
	if !now.Before(p.ExpiresAt) || expires.After(p.ExpiresAt) || e.review.host.Target.ID != p.TargetID ||
		!bridgeCanonicalSHA256(p.MachineIDSHA256) || s.MachineIDSHA256 != p.MachineIDSHA256 || e.MachineIDSHA256() != p.MachineIDSHA256 {
		return out, ErrBridgePrerequisiteEvidence
	}
	want, err := e.NewApplyStatement(plan, s.AttemptSHA256, p.InstallerSHA256, p.IsolationSHA256, expires, now)
	if err != nil || want != s || !ed25519.Verify(p.ApprovalKey, s.SigningBytes(), approve.Signature) {
		return out, ErrBridgePrerequisiteEvidence
	}
	// Derive the exact expected plan from the opaque witness on this owner.
	planHere, err := e.FreezePlan(p.LocalTarget, e.acceptedAt)
	if err != nil || planHere.ReviewDigest() != s.PlanSHA256 || planHere.CanonicalJSON() != plan.CanonicalJSON() {
		return out, ErrBridgePrerequisiteEvidence
	}
	out.AttemptSHA256, out.PlanSHA256 = s.AttemptSHA256, s.PlanSHA256
	scope, cancel := context.WithTimeout(ctx, expires.Sub(now))
	defer cancel()
	if !check(scope) || scope.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	artifact, err := bridgeVerifyInstallArtifact(p, manifest, image)
	if err != nil {
		return out, err
	}
	archive, err := openBridgeInstallArchive(scope, archivePath, e.review)
	if err != nil {
		return out, err
	}
	defer archive.Close()
	closeOriginal, err := begin(scope, s)
	if err != nil {
		// A reservation may already exist or have been persisted despite a
		// lost acknowledgement. A new spawn is never safe from this result.
		out.State = BridgeApplyPossibleEffectHold
		return out, err
	}
	if closeOriginal == nil || !check(scope) || scope.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	after, possible, err := run(scope, s, artifact, archive)
	if possible {
		out.State = BridgeApplyPossibleEffectHold
	}
	if err != nil || !possible || !bridgeCanonicalSHA256(after) || after == s.BeforeStatusSHA256 || scope.Err() != nil || !check(scope) {
		if err != nil {
			return out, err
		}
		return out, ErrBridgePrerequisiteEvidence
	}
	done := out
	done.State, done.AfterStatusSHA256 = BridgeApplyVerifiedFiniteClosure, after
	closeInput, err := json.Marshal(done)
	if closeOriginal == nil || err != nil || scope.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	done.ClosureSHA256 = bridgeInstallClosureDigest(s, closeInput)
	if err := closeOriginal(done); err != nil {
		return out, errors.Join(ErrBridgePrerequisiteEvidence, err)
	}
	return done, nil
}

func bridgeInstallClosureDigest(s BridgePrerequisiteApplyStatement, closeInput []byte) string {
	return bridgeWitnessDigest(append([]byte(bridgeInstallArtifactProtocol+"/closure-v1\x00"), append(s.SigningBytes(), closeInput...)...))
}

// ReadBridgePrerequisiteInstallResult is a target-authenticated, strictly
// read-only recovery read for a lost reply. An expired approval may identify
// a past attempt; it cannot launch one. Missing or invalid evidence remains
// held even if the package currently happens to be present.
func ReadBridgePrerequisiteInstallResult(ctx context.Context, p BridgePrerequisiteApplyPolicy, approve BridgePrerequisiteApplyApproval) (BridgePrerequisiteApplyResult, error) {
	s := approve.Statement
	out := BridgePrerequisiteApplyResult{State: BridgeApplyPossibleEffectHold}
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !bridgePrerequisiteReceiptApprovalMatches(p, approve) {
		return out, ErrBridgePrerequisiteEvidence
	}
	machine, ok := rootBridgeWitnessFile("/etc/machine-id", 128)
	if !ok || bridgeWitnessDigest(machine) != p.MachineIDSHA256 || ctx.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	out.AttemptSHA256, out.PlanSHA256 = s.AttemptSHA256, s.PlanSHA256
	root, err := bridgeOpenInstallJournal(p)
	if err != nil {
		return out, err
	}
	defer root.Close()
	return bridgeInspectRetainedInstall(ctx, s, func(name string) ([]byte, error) { return bridgeReadInstallRecord(root, name) })
}

// Historical approval still has to bind the commissioned physical target.
// Expiry intentionally isn't interpreted as an authorization to reinstall.
func bridgePrerequisiteReceiptApprovalMatches(p BridgePrerequisiteApplyPolicy, approve BridgePrerequisiteApplyApproval) bool {
	s := approve.Statement
	return len(p.ApprovalKey) == ed25519.PublicKeySize && !bytes.Equal(p.ApprovalKey, make([]byte, ed25519.PublicKeySize)) &&
		len(approve.Signature) == ed25519.SignatureSize && s.Protocol == bridgeInstallApprovalProtocol &&
		bridgeCanonicalSHA256(s.AttemptSHA256) && bridgeCanonicalSHA256(s.PlanSHA256) &&
		bridgeCanonicalSHA256(p.MachineIDSHA256) && s.MachineIDSHA256 == p.MachineIDSHA256 &&
		s.IsolationSHA256 == p.IsolationSHA256 && ed25519.Verify(p.ApprovalKey, s.SigningBytes(), approve.Signature)
}

func bridgeInspectRetainedInstall(ctx context.Context, s BridgePrerequisiteApplyStatement, read func(string) ([]byte, error)) (BridgePrerequisiteApplyResult, error) {
	out := BridgePrerequisiteApplyResult{State: BridgeApplyPossibleEffectHold, AttemptSHA256: s.AttemptSHA256, PlanSHA256: s.PlanSHA256}
	if ctx == nil || ctx.Err() != nil || read == nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	wantStarted, err := json.Marshal(s)
	if err != nil {
		return out, err
	}
	started, err := read(s.AttemptSHA256 + ".started")
	if err != nil || !bytes.Equal(wantStarted, started) || ctx.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	raw, err := read(s.AttemptSHA256 + ".closed")
	var recorded BridgePrerequisiteApplyResult
	if err != nil || json.Unmarshal(raw, &recorded) != nil || ctx.Err() != nil ||
		recorded.State != BridgeApplyVerifiedFiniteClosure || recorded.AttemptSHA256 != s.AttemptSHA256 || recorded.PlanSHA256 != s.PlanSHA256 ||
		!bridgeCanonicalSHA256(recorded.AfterStatusSHA256) || recorded.AfterStatusSHA256 == s.BeforeStatusSHA256 {
		return out, ErrBridgePrerequisiteEvidence
	}
	canonical, err := json.Marshal(recorded)
	if err != nil || !bytes.Equal(raw, canonical) {
		return out, ErrBridgePrerequisiteEvidence
	}
	digest := recorded.ClosureSHA256
	recorded.ClosureSHA256 = ""
	clear, err := json.Marshal(recorded)
	if err != nil || bridgeInstallClosureDigest(s, clear) != digest || ctx.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	recorded.ClosureSHA256 = digest
	return recorded, nil
}
