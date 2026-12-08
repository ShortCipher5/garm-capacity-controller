//go:build linux && amd64 && go1.26

package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Build the real worker, then run it only against synthetic package files.
// The installed privilege/network namespace and independent local-host pins
// are deliberately not exercised in this unprivileged fixture.
func TestBridgeWitnessStaticWorkerAndOpaquePlanRoundTrip(t *testing.T) {
	folder := t.TempDir()
	binary := filepath.Join(folder, "capacity-dpkg-diagnostic")
	build := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"),
		"build", "-trimpath", "-ldflags=-s -w -buildid=", "-o", binary, "../../cmd/capacity-dpkg-diagnostic")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=", "GOARCH=amd64", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build exact fixture worker: %v (%s)", err, out)
	}
	image, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Repeat("9", 40)
	pin := bridgeWitnessDigest(image)
	m := bridgeDPKGWorkerArtifactManifest{Version: 1, Role: bridgeDPKGWorkerArtifactRole, Name: bridgeDPKGWorkerArtifactName,
		Platform: "linux/amd64", SourceCommit: source, Protocol: bridgeDPKGWorkerArtifactProtocol, Mode: "0555",
		Size: len(image), SHA256: pin}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifest = append(manifest, '\n')
	artifact, err := verifyBridgeDPKGWorkerArtifact(manifest, image, bridgeWitnessDigest(manifest), source)
	if err != nil {
		t.Fatalf("real static worker did not satisfy reviewed ELF envelope: %v", err)
	}
	if f, err := sealBridgeWitnessExecutable(artifact); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			t.Skipf("executable memfd refused by fixture kernel: %v", err)
		}
		t.Fatal(err)
	} else {
		f.Close()
	}
	root := filepath.Join(folder, "synthetic-admindir")
	for _, name := range []string{"triggers", "updates"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"lock-frontend", "lock", "triggers/Lock", "triggers/Unincorp"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	status := []byte("Package: base-files\nArchitecture: amd64\nStatus: install ok installed\nVersion: 13.1\n\n")
	if err := os.WriteFile(filepath.Join(root, "status"), status, 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	data := []byte("synthetic independently approved archive")
	_, archive := bridgePackageSource(t, data)
	review := bridgePackageReviewFixture(t, bridgePackageFixture(t, data, false), strings.Repeat("a", 64))
	review.start = time.Now().Add(-2 * time.Second)
	review.expiry = review.start.Add(time.Minute)
	machine := strings.Repeat("c", 64)
	challenge, ok := review.PrerequisiteWitnessChallenge(time.Now(), machine)
	if !ok {
		t.Fatal("fresh fixture challenge withheld")
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid())
	uid := owner
	attr := &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	if owner == 0 {
		uid = 65532
		attr.Credential = &syscall.Credential{Uid: uid, Gid: uid}
	}
	p := BridgePrerequisiteWitnessPolicy{TargetID: challenge.Host.Target.ID,
		MachineIDSHA256: machine, HostKeyFingerprint: challenge.Host.Target.HostKeyFingerprint,
		WorkerManifestSHA256: bridgeWitnessDigest(manifest), WorkerSourceCommit: source, WorkerArtifactSHA256: pin,
		WorkerIsolationSHA256: BridgePrerequisiteWorkerIsolationSHA256(), ChildUID: uid, ExpiresAt: review.expiry, Signer: signer}
	local := func() bool { return true } // exact host path is exercised only on a commissioned target
	capture := func(ctx context.Context, deadline time.Time, a bridgeDPKGWorkerArtifact, b bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, error) {
		return captureBridgeWitnessFromRootFD(ctx, deadline, a, b, fd, owner, uid, attr)
	}
	changed := challenge
	changed.MachineIDSHA256 = strings.Repeat("b", 64)
	foreignLocal := func() bool { t.Fatal("foreign controller pin crossed into local witness"); return false }
	if _, err := produceBridgePrerequisiteWitness(t.Context(), changed, p, manifest, image, foreignLocal, capture); !errors.Is(err, ErrBridgePrerequisiteEvidence) {
		t.Fatalf("worker accepted a changed controller machine pin: %v", err)
	}
	wire, err := produceBridgePrerequisiteWitness(t.Context(), challenge, p, manifest, image, local, capture)
	if err != nil {
		t.Fatalf("read-only diagnostic did not yield a signed, reaped result: %v", err)
	}
	trust := BridgePrerequisiteWorkerTrust{PublicKey: pub, MachineIDSHA256: machine, WorkerSourceCommit: source, WorkerArtifactSHA256: pin,
		WorkerIsolationSHA256: p.WorkerIsolationSHA256, ExpiresAt: p.ExpiresAt}
	evidence, err := VerifyBridgePrerequisiteEvidence(t.Context(), review, archive, wire, trust)
	if err != nil || evidence.Package().Action != BridgePackageInstall || evidence.StatusSHA256() != bridgeWitnessDigest(status) {
		t.Fatalf("bridge rejecting exact real diagnostic witness: %v", err)
	}
	if read, err := os.ReadFile(filepath.Join(root, "status")); err != nil || string(read) != string(status) {
		t.Fatal("worker did not preserve the read-only package database")
	}
	capture = func(context.Context, time.Time, bridgeDPKGWorkerArtifact, bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, error) {
		return bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerCleanupUnconfirmed
	}
	if wire, err := produceBridgePrerequisiteWitness(t.Context(), challenge, p, manifest, image, local, capture); len(wire) != 0 ||
		!errors.Is(err, ErrBridgePrerequisiteWitnessUnconfirmed) {
		t.Fatal("uncertain child reaping furnished a witness", err)
	}
}
