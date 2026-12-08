//go:build linux && go1.26

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const bridgeEvidenceWorkerArg = "--bridge-dpkg-witness-v1"
const bridgeEvidenceWorkerMax = 8 * time.Second
const bridgeEvidenceWorkerIsolation = "bridge-dpkg-witness/linux-amd64/v1: static sealed FD; no network/IPC/UTS sharing; non-root/no-new-privileges; session/PDEATHSIG; fixed owned package descriptors; exact pidfd reap"

// One prior child with uncertain cleanup permanently withdraws this installed
// process. Never let concurrency, cancellation or another review bypass it.
var bridgeWitnessOwnerState atomic.Uint32

var ErrBridgePrerequisiteWitnessUnconfirmed = errors.New("qualified bridge witness cleanup unconfirmed; stop the owner and seek a new review")

// BridgePrerequisiteWitnessChallenge is an immutable-by-value request sent by
// the controller over its separately authorized and authenticated target
// transport. It is not a credential; the producer must still establish the
// same local host/profile and the gateway must validate its signed result.
type BridgePrerequisiteWitnessChallenge struct {
	MachineIDSHA256 string                     `json:"machine_id_sha256"`
	Host            BridgeDependencyReviewHost `json:"host"`
	InputSHA256     string                     `json:"input_sha256"`
	ArchiveSHA256   string                     `json:"archive_sha256"`
	ObservedAt      time.Time                  `json:"observed_at"`
	ExpiresAt       time.Time                  `json:"expires_at"`
}

func (r BridgeDependencyReview) PrerequisiteWitnessChallenge(now time.Time, machineIDSHA256 string) (BridgePrerequisiteWitnessChallenge, bool) {
	if !r.current(now) || !bridgeCanonicalSHA256(machineIDSHA256) {
		return BridgePrerequisiteWitnessChallenge{}, false
	}
	return BridgePrerequisiteWitnessChallenge{MachineIDSHA256: machineIDSHA256, Host: r.host, InputSHA256: r.input.DocumentSHA256(),
		ArchiveSHA256: r.input.Package().SHA256, ObservedAt: r.start.UTC(), ExpiresAt: r.expiry.UTC()}, true
}

// BridgePrerequisiteWitnessPolicy is root-owned local installation config,
// not supplied with a challenge. Commission this exact supervisor, static
// artifact, Debian runtime and dedicated child service UID before enrollment.
type BridgePrerequisiteWitnessPolicy struct {
	TargetID              string
	MachineIDSHA256       string
	HostKeyFingerprint    string
	WorkerManifestSHA256  string
	WorkerSourceCommit    string
	WorkerArtifactSHA256  string
	WorkerIsolationSHA256 string
	ChildUID              uint32
	ExpiresAt             time.Time
	Signer                ed25519.PrivateKey
}

// BridgePrerequisiteWorkerIsolationSHA256 identifies the exact implemented
// launch profile. It is not by itself an attestation or activation signal.
func BridgePrerequisiteWorkerIsolationSHA256() string {
	return bridgeWitnessDigest([]byte(bridgeEvidenceWorkerIsolation))
}

func bridgeWitnessDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (p BridgePrerequisiteWitnessPolicy) accepts(c BridgePrerequisiteWitnessChallenge, now time.Time) bool {
	h := c.Host
	return bridgeTargetIDPattern.MatchString(p.TargetID) && h.Target.ID == p.TargetID &&
		bridgeCanonicalSHA256(p.MachineIDSHA256) && c.MachineIDSHA256 == p.MachineIDSHA256 && bridgeSSHFingerprint(p.HostKeyFingerprint) &&
		h.Target.HostKeyFingerprint == p.HostKeyFingerprint && h.RecipeSHA256 == RecipeHash() &&
		h.NativeArchitecture == "amd64" && h.Daemon.State == "pristine_missing_dnsmasq" &&
		bridgeCanonicalSHA256(h.ObservationNonce) && bridgeCanonicalSHA256(h.Daemon.CertificateSHA256) &&
		bridgeCanonicalSHA256(c.InputSHA256) && bridgeCanonicalSHA256(c.ArchiveSHA256) &&
		bridgeCanonicalSHA256(p.WorkerManifestSHA256) && bridgeCanonicalSHA256(p.WorkerArtifactSHA256) &&
		bridgeDPKGWorkerSourceCommit(p.WorkerSourceCommit) && p.WorkerIsolationSHA256 == BridgePrerequisiteWorkerIsolationSHA256() &&
		p.ChildUID > 0 && p.ChildUID < 65535 && len(p.Signer) == ed25519.PrivateKeySize &&
		bytes.Equal(ed25519.NewKeyFromSeed(p.Signer.Seed()), p.Signer) &&
		!now.Before(c.ObservedAt) && now.Before(c.ExpiresAt) && now.Before(p.ExpiresAt) &&
		c.ExpiresAt.Sub(c.ObservedAt) <= bridgeReviewLifetime
}

// ProduceBridgePrerequisiteWitness runs only the independently reviewed,
// sealed static dpkg diagnostic on the local commissioned target. It never
// executes APT/dpkg or opens network sources. The signing key stays in the
// supervisor; the worker inherits only its request and six exact descriptors.
// Use a dedicated root process with an external lifetime/kill boundary.
// Cleanup uncertainty must stop this owner; never retry it on the same review.
func ProduceBridgePrerequisiteWitness(ctx context.Context, c BridgePrerequisiteWitnessChallenge, p BridgePrerequisiteWitnessPolicy, workerManifest, workerImage []byte) (_ []byte, resultErr error) {
	if os.Geteuid() != 0 || runtime.GOARCH != "amd64" || ctx == nil || ctx.Err() != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	if !bridgeWitnessOwnerState.CompareAndSwap(0, 1) {
		if bridgeWitnessOwnerState.Load() == 2 {
			return nil, ErrBridgePrerequisiteWitnessUnconfirmed
		}
		return nil, ErrBridgePrerequisiteEvidence
	}
	defer func() {
		if errors.Is(resultErr, ErrBridgePrerequisiteWitnessUnconfirmed) {
			bridgeWitnessOwnerState.Store(2)
		} else {
			bridgeWitnessOwnerState.Store(0)
		}
	}()
	verifyHost := func() bool {
		release, ok := rootBridgeWitnessFile("/usr/lib/os-release", 4096)
		if !ok || !bytes.Contains(append([]byte{'\n'}, release...), []byte("\nID=debian\n")) ||
			!bytes.Contains(append([]byte{'\n'}, release...), []byte("\nVERSION_ID=\"13\"\n")) {
			return false
		}
		machine, ok := rootBridgeWitnessFile("/etc/machine-id", 128)
		if !ok || bridgeWitnessDigest(machine) != p.MachineIDSHA256 {
			return false
		}
		host, ok := rootBridgeWitnessFile("/etc/ssh/ssh_host_ed25519_key.pub", 4096)
		if !ok {
			return false
		}
		key, err := hostbootstrap.PublicKey(string(host))
		return err == nil && key.Type() == ssh.KeyAlgoED25519 && ssh.FingerprintSHA256(key) == p.HostKeyFingerprint
	}
	launch := func(scope context.Context, deadline time.Time, art bridgeDPKGWorkerArtifact, binding bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, error) {
		return captureBridgeWitnessInDirectory(scope, deadline, art, binding, "/var/lib/dpkg", 0, p.ChildUID,
			&syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL,
				Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
				Credential: &syscall.Credential{Uid: p.ChildUID, Gid: p.ChildUID}})
	}
	return produceBridgePrerequisiteWitness(ctx, c, p, workerManifest, workerImage, verifyHost, launch)
}

func rootBridgeWitnessFile(path string, limit int64) ([]byte, bool) {
	// Fixed root-controlled files, never a path supplied by the challenge.
	if !bridgeWitnessProtectedDirectory(filepath.Dir(path), 0) {
		return nil, false
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(fd), "bridge-witness-host-pin")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG ||
		before.Uid != 0 || before.Mode&0022 != 0 || before.Size <= 0 || before.Size > limit || before.Nlink != 1 {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	return raw, err == nil && int64(len(raw)) == before.Size && unix.Fstat(fd, &after) == nil &&
		after.Dev == before.Dev && after.Ino == before.Ino && after.Size == before.Size &&
		after.Mtim == before.Mtim && after.Ctim == before.Ctim
}

func produceBridgePrerequisiteWitness(ctx context.Context, c BridgePrerequisiteWitnessChallenge, p BridgePrerequisiteWitnessPolicy,
	manifest, image []byte, local func() bool, capture func(context.Context, time.Time, bridgeDPKGWorkerArtifact, bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || local == nil || capture == nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	start := time.Now()
	if !p.accepts(c, start) || start.Truncate(time.Millisecond).Before(c.ObservedAt) || !local() {
		return nil, ErrBridgePrerequisiteEvidence
	}
	deadline := start.Add(min(bridgeEvidenceWorkerMax, c.ExpiresAt.Sub(start), p.ExpiresAt.Sub(start)))
	scope, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	worker, err := verifyBridgeDPKGWorkerArtifact(manifest, image, p.WorkerManifestSHA256, p.WorkerSourceCommit)
	if err != nil || worker.manifest.SHA256 != p.WorkerArtifactSHA256 || scope.Err() != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	host, err := json.Marshal(c.Host)
	if err != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	request, err := json.Marshal(c)
	if err != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	binding := bridgeDPKGWorkerBinding{hex.EncodeToString(nonce[:]), bridgeWitnessDigest(request), c.InputSHA256}
	snapshot, err := capture(scope, deadline, worker, binding)
	reaped := time.Now()
	if errors.Is(err, errBridgeDPKGWorkerCleanupUnconfirmed) {
		return nil, ErrBridgePrerequisiteWitnessUnconfirmed
	}
	if err != nil || scope.Err() != nil || reaped.UnixMilli() <= start.UnixMilli() ||
		reaped.Round(0).Before(start.Round(0)) || !reaped.Before(deadline) || !local() {
		return nil, ErrBridgePrerequisiteEvidence
	}
	expiry := minTime(c.ExpiresAt, p.ExpiresAt, start.Add(bridgePrerequisiteWorkerMaxAge)).Truncate(time.Millisecond)
	s := BridgePrerequisiteWorkerStatement{
		Protocol: bridgePrerequisiteWorkerProtocol, MachineIDSHA256: p.MachineIDSHA256, HostSHA256: bridgeWitnessDigest(host), ObservationNonce: c.Host.ObservationNonce,
		InputSHA256: c.InputSHA256, ArchiveSHA256: c.ArchiveSHA256, WorkerSourceCommit: p.WorkerSourceCommit,
		WorkerArtifactSHA256: p.WorkerArtifactSHA256, WorkerIsolationSHA256: p.WorkerIsolationSHA256,
		NativeArchitecture: c.Host.NativeArchitecture, StatusSHA256: hex.EncodeToString(snapshot.statusSHA256[:]),
		StartedUnixMS: start.UnixMilli(), ReapedUnixMS: reaped.UnixMilli(), ExpiresUnixMS: expiry.UnixMilli(),
	}
	switch snapshot.packageRow.state {
	case bridgeDPKGNotPresent:
		s.State = BridgePackageAbsent
	case bridgeDPKGInstalled:
		s.State, s.InstalledVersion = BridgePackageInstalled, snapshot.packageRow.version
	default:
		return nil, ErrBridgePrerequisiteEvidence
	}
	body, err := json.Marshal(s)
	finish := time.Now()
	if err != nil || scope.Err() != nil || finish.Round(0).Before(reaped.Round(0)) || !finish.Before(expiry) || !bridgeCanonicalSHA256(s.StatusSHA256) {
		return nil, ErrBridgePrerequisiteEvidence
	}
	signature := ed25519.Sign(p.Signer, append([]byte(bridgePrerequisiteWorkerProtocol+"\x00"), body...))
	raw, err := json.Marshal(bridgePrerequisiteWorkerEnvelope{s, signature})
	finish = time.Now()
	if err != nil || len(raw) > bridgePrerequisiteWorkerLimit || scope.Err() != nil || finish.Round(0).Before(reaped.Round(0)) || !finish.Before(expiry) {
		return nil, ErrBridgePrerequisiteEvidence
	}
	return raw, nil
}

func minTime(first time.Time, rest ...time.Time) time.Time {
	for _, next := range rest {
		if next.Before(first) {
			first = next
		}
	}
	return first
}

func bridgeWitnessProtectedDirectory(path string, owner uint32) bool {
	for at := path; ; at = filepath.Dir(at) {
		fd, err := unix.Openat2(unix.AT_FDCWD, at, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
		})
		if err != nil {
			return false
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		closeErr := unix.Close(fd)
		if err != nil || closeErr != nil || st.Uid != owner || st.Mode&0022 != 0 {
			return false
		}
		if at == "/" {
			return true
		}
	}
}

func captureBridgeWitnessInDirectory(ctx context.Context, deadline time.Time, worker bridgeDPKGWorkerArtifact, binding bridgeDPKGWorkerBinding,
	dir string, owner, childUID uint32, proc *syscall.SysProcAttr) (bridgeDPKGWorkerCapture, error) {
	var none bridgeDPKGWorkerCapture
	if owner == 0 && !bridgeWitnessProtectedDirectory(dir, owner) {
		return none, ErrBridgePrerequisiteEvidence
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return none, ErrBridgePrerequisiteEvidence
	}
	defer unix.Close(fd)
	var original unix.Stat_t
	if unix.Fstat(fd, &original) != nil {
		return none, ErrBridgePrerequisiteEvidence
	}
	result, err := captureBridgeWitnessFromRootFD(ctx, deadline, worker, binding, fd, owner, childUID, proc)
	if err != nil {
		return none, err
	}
	current, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return none, ErrBridgePrerequisiteEvidence
	}
	defer unix.Close(current)
	var later unix.Stat_t
	if unix.Fstat(current, &later) != nil || original.Dev != later.Dev || original.Ino != later.Ino ||
		original.Uid != later.Uid || original.Mode != later.Mode || ctx.Err() != nil {
		return none, ErrBridgePrerequisiteEvidence
	}
	return result, nil
}

func captureBridgeWitnessFromRootFD(ctx context.Context, deadline time.Time, worker bridgeDPKGWorkerArtifact, binding bridgeDPKGWorkerBinding,
	fd int, owner, childUID uint32, proc *syscall.SysProcAttr) (bridgeDPKGWorkerCapture, error) {
	var none bridgeDPKGWorkerCapture
	before, err := bridgeDPKGOpenWitnessSources(fd, owner)
	if err != nil {
		return none, err
	}
	defer closeBridgeWitnessSources(before)
	expected := bridgeDPKGWorkerRequestExpected{binding: binding, nativeArch: "amd64"}
	for i, f := range before {
		expected.descriptors[i], err = bridgeDPKGStat(f)
		if err != nil {
			return none, err
		}
	}
	after, err := bridgeDPKGOpenWitnessSources(fd, owner)
	if err != nil {
		return none, err
	}
	defer closeBridgeWitnessSources(after)
	for i, f := range after {
		measured, err := bridgeDPKGStat(f)
		if err != nil || measured != expected.descriptors[i] {
			return none, ErrBridgePrerequisiteEvidence
		}
	}
	result, err := runBridgeDPKGWitnessWorker(ctx, deadline, worker, expected, after, childUID, proc)
	if err != nil {
		return none, err
	}
	observed, err := bridgeDPKGOpenWitnessSources(fd, owner)
	if err != nil {
		return none, err
	}
	defer closeBridgeWitnessSources(observed)
	for i, f := range observed {
		measured, err := bridgeDPKGStat(f)
		if err != nil || measured != expected.descriptors[i] || ctx.Err() != nil {
			return none, ErrBridgePrerequisiteEvidence
		}
	}
	return result, nil
}

func closeBridgeWitnessSources(files [6]*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

func bridgeDPKGOpenWitnessSources(parent int, owner uint32) ([6]*os.File, error) {
	return bridgeDPKGOpenScopedSources(parent, owner, false)
}

func bridgeDPKGOpenWitnessSourcesExceptFrontend(parent int, owner uint32) ([6]*os.File, error) {
	return bridgeDPKGOpenScopedSources(parent, owner, true)
}

func bridgeDPKGOpenScopedSources(parent int, owner uint32, omitFrontend bool) (out [6]*os.File, resultErr error) {
	var p unix.Stat_t
	if unix.Fstat(parent, &p) != nil || p.Uid != owner || p.Mode&0022 != 0 || p.Mode&unix.S_IFMT != unix.S_IFDIR {
		return out, ErrBridgePrerequisiteEvidence
	}
	defer func() {
		if resultErr != nil {
			closeBridgeWitnessSources(out)
			out = [6]*os.File{}
		}
	}()
	open := func(base int, path string, flags uint64) (int, error) {
		return unix.Openat2(base, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC | unix.O_NONBLOCK,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	}
	// All six files share one pinned administrative directory; the only
	// intermediate directory must be just as protected.
	triggers, err := open(parent, "triggers", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return out, err
	}
	defer unix.Close(triggers)
	var d unix.Stat_t
	if unix.Fstat(triggers, &d) != nil || d.Uid != owner || d.Mode&0022 != 0 || d.Dev != p.Dev {
		return out, ErrBridgePrerequisiteEvidence
	}
	for i, slot := range bridgeDPKGWorkerDescriptorSchema() {
		if i == 0 && omitFrontend {
			continue
		}
		flags, kind := uint64(unix.O_RDONLY), uint32(unix.S_IFREG)
		if slot.readWrite {
			flags = unix.O_RDWR // only the worker's POSIX exclusion writes
		}
		if slot.directory {
			flags |= unix.O_DIRECTORY
			kind = unix.S_IFDIR
		}
		base, path := parent, slot.relativePath
		if inner, ok := strings.CutPrefix(path, "triggers/"); ok {
			base, path = triggers, inner
		}
		handle, err := open(base, path, flags)
		if err != nil {
			return out, err
		}
		out[i] = os.NewFile(uintptr(handle), "reviewed-dpkg-source")
		var st unix.Stat_t
		if unix.Fstat(handle, &st) != nil || st.Uid != owner || st.Mode&0022 != 0 ||
			st.Mode&unix.S_IFMT != kind || st.Dev != p.Dev || (kind == unix.S_IFREG && st.Nlink != 1) {
			return out, ErrBridgePrerequisiteEvidence
		}
	}
	current, err := open(parent, "triggers", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return out, err
	}
	defer unix.Close(current)
	var later unix.Stat_t
	if unix.Fstat(current, &later) != nil || d.Dev != later.Dev || d.Ino != later.Ino || d.Uid != later.Uid || d.Mode != later.Mode {
		return out, ErrBridgePrerequisiteEvidence
	}
	return out, nil
}

func runBridgeDPKGWitnessWorker(ctx context.Context, deadline time.Time, worker bridgeDPKGWorkerArtifact, expected bridgeDPKGWorkerRequestExpected,
	sources [6]*os.File, childUID uint32, proc *syscall.SysProcAttr) (bridgeDPKGWorkerCapture, error) {
	var none bridgeDPKGWorkerCapture
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(deadline) || proc == nil || childUID == 0 ||
		!bridgeCanonicalSHA256(worker.manifestSHA256) || worker.exactBytes == "" {
		return none, ErrBridgePrerequisiteEvidence
	}
	execFile, err := sealBridgeWitnessExecutable(worker)
	if err != nil {
		return none, err
	}
	defer execFile.Close()
	raw, err := encodeBridgeDPKGWorkerRequest(expected)
	if err != nil {
		return none, err
	}
	transport, err := stageBridgeDPKGWorkerRequest(raw, expected)
	if err != nil {
		return none, err
	}
	defer transport.close()
	request, err := transport.take()
	if err != nil {
		return none, err
	}
	defer request.Close()
	r, w, err := os.Pipe()
	if err != nil {
		return none, err
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		r.Close()
		w.Close()
		return none, err
	}
	defer null.Close()
	files := append([]*os.File{null, w, null, execFile, request}, sources[:]...)
	b := expected.binding
	args := []string{bridgeDPKGWorkerArtifactName, bridgeEvidenceWorkerArg, b.nonce, b.scopeSHA256, b.inputSHA256, expected.nativeArch, strconv.FormatUint(uint64(childUID), 10)}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		r.Close()
		w.Close()
		return none, ErrBridgePrerequisiteEvidence
	}
	// Linux associates the parent-death signal with the actual birth thread.
	// Do not let the Go runtime retire that thread while the child is owned.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child, err := os.StartProcess("/proc/self/fd/3", args, &os.ProcAttr{Dir: "/", Env: []string{"LANG=C", "LC_ALL=C"}, Files: files, Sys: proc})
	closeErr := w.Close()
	if err != nil {
		r.Close()
		return none, err
	}
	completion := ownBridgeDPKGWorkerCompletion(child, r, b)
	if closeErr != nil {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, _ = completion.finish(cancelled, deadline)
		return none, errBridgeDPKGWorkerCleanupUnconfirmed
	}
	return completion.finish(ctx, deadline)
}

func sealBridgeWitnessExecutable(worker bridgeDPKGWorkerArtifact) (*os.File, error) {
	fd, err := unix.MemfdCreate("garm-dpkg-diagnostic-exec", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_EXEC)
	if err != nil {
		return nil, err
	}
	writer := os.NewFile(uintptr(fd), "reviewed-dpkg-executable-writer")
	// Keep a single owner for the write descriptor.
	defer func() { _ = writer.Close() }()
	if n, err := io.Copy(writer, strings.NewReader(worker.exactBytes)); err != nil || n != int64(worker.manifest.Size) ||
		unix.Fchmod(fd, 0555) != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	seals := bridgeDPKGWorkerRequestSeals | unix.F_SEAL_FUTURE_WRITE
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return nil, ErrBridgePrerequisiteEvidence
	}
	held, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	reader := os.NewFile(uintptr(held), "reviewed-dpkg-executable")
	var a, b unix.Stat_t
	actualSeals, se := unix.FcntlInt(uintptr(held), unix.F_GET_SEALS, 0)
	if unix.Fstat(fd, &a) != nil || unix.Fstat(held, &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino ||
		b.Nlink != 0 || b.Size != int64(worker.manifest.Size) || b.Mode != unix.S_IFREG|0555 || se != nil || actualSeals != seals {
		reader.Close()
		return nil, ErrBridgePrerequisiteEvidence
	}
	hash := sha256.New()
	if n, err := io.Copy(hash, io.NewSectionReader(reader, 0, b.Size)); err != nil || n != b.Size ||
		hex.EncodeToString(hash.Sum(nil)) != worker.manifest.SHA256 {
		reader.Close()
		return nil, ErrBridgePrerequisiteEvidence
	}
	return reader, nil
}

// RunBridgeDPKGDiagnosticWorker is the narrow static executable entrypoint.
// Never call inside a long-lived process: on any returned error exit. It
// accepts only its inherited fixed descriptor layout and prints no errors,
// signs no result, opens no paths, and cannot invoke a package manager.
func RunBridgeDPKGDiagnosticWorker(args []string) error {
	if len(args) != 6 || args[0] != bridgeEvidenceWorkerArg || args[4] != "amd64" ||
		runtime.GOARCH != "amd64" || os.Geteuid() <= 0 {
		return ErrBridgePrerequisiteEvidence
	}
	uid, err := strconv.ParseUint(args[5], 10, 16)
	if err != nil || uint64(os.Geteuid()) != uid || strconv.FormatUint(uid, 10) != args[5] ||
		unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		return ErrBridgePrerequisiteEvidence
	}
	expected := bridgeDPKGWorkerRequestExpected{binding: bridgeDPKGWorkerBinding{args[1], args[2], args[3]}, nativeArch: args[4]}
	if !expected.binding.valid() || unix.Close(3) != nil {
		return ErrBridgePrerequisiteEvidence
	}
	unix.CloseOnExec(4)
	request := os.NewFile(4, "exact-worker-request")
	var refs [6]bridgeDPKGWorkerLockRef
	for i := range refs {
		fd := uintptr(5 + i)
		unix.CloseOnExec(int(fd))
		f := os.NewFile(fd, "exact-worker-input")
		actual, err := bridgeDPKGStat(f)
		if err != nil {
			return ErrBridgePrerequisiteEvidence
		}
		expected.descriptors[i] = actual
		refs[i] = bridgeDPKGWorkerLockRef{f, actual}
	}
	// Canonical expected request is derived jointly from parent's independently
	// pinned descriptor roles and this direct remap, not from raw request bytes.
	if _, err := consumeBridgeDPKGWorkerRequest(request, expected); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), bridgeEvidenceWorkerMax)
	defer cancel()
	capture, err := captureBridgeDPKGWorkerCandidate(ctx, bridgeDPKGWorkerCaptureSet{
		locks:  bridgeDPKGWorkerLockSet{frontend: refs[0], database: refs[1], triggers: refs[2]},
		status: refs[3], updates: refs[4], unincorp: refs[5],
	}, expected.nativeArch)
	if err != nil {
		return err
	}
	line, err := encodeBridgeDPKGWorkerResult(expected.binding, capture)
	if err != nil {
		return err
	}
	n, err := os.Stdout.Write(line)
	if err != nil || n != len(line) {
		return ErrBridgePrerequisiteEvidence
	}
	return nil
}
