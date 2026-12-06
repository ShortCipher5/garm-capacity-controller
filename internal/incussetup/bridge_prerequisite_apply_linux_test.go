//go:build linux && amd64 && go1.26

package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func TestBridgeApplyExactApprovedSyntheticInstaller(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db := filepath.Join(dir, "package-fixture")
	for _, name := range []string{"updates", "triggers"} {
		if err := os.MkdirAll(filepath.Join(db, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"lock-frontend", "lock", "triggers/Lock", "triggers/Unincorp"} {
		if err := os.WriteFile(filepath.Join(db, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	status := []byte("Package: base-files\nArchitecture: amd64\nStatus: install ok installed\nVersion: 13.1\n\n")
	statusPath := filepath.Join(db, "status")
	if err := os.WriteFile(statusPath, status, 0600); err != nil {
		t.Fatal(err)
	}
	const fixtureArchive = "synthetic separately signed package bytes"
	_, archivePath := bridgePackageSource(t, []byte(fixtureArchive))
	input := bridgePackageFixture(t, []byte(fixtureArchive), false)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Address: "192.0.2.11", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(host)), AdminFingerprint: ssh.FingerprintSHA256(other)}
	now := time.Now()
	review, err := target.inspectBridgeDependencyReview(ctx, "fixture", input, time.Now,
		func(context.Context) (Report, error) {
			no := false
			return Report{State: "pristine_missing_dnsmasq", Outcome: "observed", Version: "6.0.4",
				Nonce: strings.Repeat("a", 64), Certificate: strings.Repeat("b", 64),
				NativeArchitecture: "amd64", Eligible: &no}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	pkg := input.Package()
	after := append(append([]byte(nil), status...), []byte("Package: dnsmasq-base\nArchitecture: amd64\nStatus: install ok installed\nVersion: "+pkg.Version+"\n\n")...)
	src := `package main
import ("io";"os")
func main(){
 if len(os.Args)!=7 || os.Args[1]!="garm-bridge-prerequisite-install/worker-v1" || os.Getenv("PATH")!="" { os.Exit(2) }
 ready:=os.NewFile(6,"ready")
 if _,err:=ready.Write([]byte{1});err!=nil || ready.Close()!=nil { os.Exit(2) }
 gate:=os.NewFile(5,"release")
 var one [1]byte
 if _,err:=io.ReadFull(gate,one[:]);err!=nil || one[0]!=1 { os.Exit(2) }
 payload,err:=io.ReadAll(os.NewFile(4,"archive"))
 if err!=nil || string(payload)!=` + strconv.Quote(fixtureArchive) + ` { os.Exit(2) }
 if os.WriteFile(` + strconv.Quote(statusPath) + `,[]byte(` + strconv.Quote(string(after)) + `),0600)!=nil { os.Exit(2) }
}`
	sourcePath, bin := filepath.Join(dir, "fixture.go"), filepath.Join(dir, "static-fixture")
	if err := os.WriteFile(sourcePath, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-trimpath", "-ldflags=-s -w -buildid=", "-o", bin, sourcePath)
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=", "GOARCH=amd64", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building inert fixture installer: %v (%s)", err, out)
	}
	image, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	p := BridgePrerequisiteApplyPolicy{
		LocalTarget: target, TargetID: "fixture", MachineIDSHA256: strings.Repeat("d", 64), ApprovalKey: pub,
		InstallerSourceCommit: strings.Repeat("c", 40), InstallerSHA256: bridgeWitnessDigest(image),
		IsolationSHA256: BridgePrerequisiteInstallIsolationSHA256(), ExpiresAt: now.Add(time.Minute),
	}
	m := bridgeDPKGWorkerArtifactManifest{Version: 1, Role: bridgeInstallArtifactRole, Name: bridgeInstallArtifactName,
		Platform: "linux/amd64", SourceCommit: p.InstallerSourceCommit, Protocol: bridgeInstallArtifactProtocol,
		Mode: "0555", Size: len(image), SHA256: p.InstallerSHA256}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifest = append(manifest, '\n')
	p.InstallerManifestSHA256 = bridgeWitnessDigest(manifest)
	accepted := time.Now()
	evidence := BridgePrerequisiteEvidence{review: review, packageRow: BridgeDependencyPackage{Name: pkg.Name,
		Architecture: pkg.Architecture, Before: BridgePackageAbsent, Action: BridgePackageInstall, Version: pkg.Version,
		Archive: DebianBridgeArchivePin{pkg.Suite, pkg.ReleaseSHA256, pkg.IndexSHA256, pkg.SHA256}},
		acceptedAt: accepted, observedAt: accepted, expiresAt: accepted.Add(25 * time.Second), statusSHA256: bridgeWitnessDigest(status),
		witnessSHA256: strings.Repeat("f", 64), machineIDSHA256: p.MachineIDSHA256}
	plan, err := evidence.FreezePlan(target, accepted)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := evidence.NewApplyStatement(plan, strings.Repeat("1", 64), p.InstallerSHA256, p.IsolationSHA256, accepted.Add(20*time.Second), accepted)
	if err != nil {
		t.Fatal(err)
	}
	good := BridgePrerequisiteApplyApproval{stmt, ed25519.Sign(priv, stmt.SigningBytes())}
	check := func(context.Context) bool { return true } // no installed target or token is used here
	spent, started, closed := false, false, false
	begin := func(_ context.Context, s BridgePrerequisiteApplyStatement) (func(BridgePrerequisiteApplyResult) error, error) {
		if spent || s != stmt {
			return nil, errors.New("held original intent")
		}
		spent = true
		return func(r BridgePrerequisiteApplyResult) error {
			if r.State != BridgeApplyVerifiedFiniteClosure || !bridgeCanonicalSHA256(r.ClosureSHA256) {
				return errors.New("invalid closure")
			}
			closed = true
			return nil
		}, nil
	}
	run := func(scope context.Context, s BridgePrerequisiteApplyStatement, worker bridgeDPKGWorkerArtifact, archive *os.File) (string, bool, error) {
		if !spent || started {
			return "", false, errors.New("unexpected physical dispatch")
		}
		started = true
		return bridgeLaunchReviewedInstall(scope, s, pkg.Version, worker, archive, db, uint32(os.Geteuid()), check,
			&syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}, false)
	}
	dispatch := func(a BridgePrerequisiteApplyApproval) (BridgePrerequisiteApplyResult, error) {
		return dispatchBridgePrerequisiteInstall(ctx, evidence, plan, a, p, manifest, image, archivePath, check, begin, run)
	}
	artifact, err := bridgeVerifyInstallArtifact(p, manifest, image)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := sealBridgeWitnessExecutable(artifact); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			t.Skipf("fixture kernel lacks approved executable memfd: %v", err)
		}
		t.Fatal(err)
	} else {
		f.Close()
	}
	foreignPin := good
	foreignPin.Statement.MachineIDSHA256 = strings.Repeat("b", 64)
	foreignPin.Signature = ed25519.Sign(priv, foreignPin.Statement.SigningBytes())
	if out, err := dispatch(foreignPin); err == nil || out.State != BridgeApplyRefusedBeforeSpawn || spent || started {
		t.Fatalf("same signer could spend on a foreign machine: %+v %v", out, err)
	}
	if !bridgePrerequisiteReceiptApprovalMatches(p, good) || bridgePrerequisiteReceiptApprovalMatches(p, foreignPin) {
		t.Fatal("historical approval crossed a different machine pin")
	}
	foreign := good
	foreign.Statement.ObservationNonce = strings.Repeat("2", 64)
	foreign.Signature = ed25519.Sign(priv, foreign.Statement.SigningBytes())
	if out, err := dispatch(foreign); err == nil || out.State != BridgeApplyRefusedBeforeSpawn || spent || started {
		t.Fatalf("foreign approval crossed dispatch: %+v %v", out, err)
	}
	if out, err := dispatch(good); err != nil || out.State != BridgeApplyVerifiedFiniteClosure ||
		out.AfterStatusSHA256 != bridgeWitnessDigest(after) || !started || !closed {
		t.Fatalf("real child fixture did not produce exact finite closure: %+v %v", out, err)
	}
	if out, err := dispatch(good); err == nil || out.State != BridgeApplyPossibleEffectHold || out.ClosureSHA256 != "" {
		t.Fatalf("repeat journal intent was accepted: %+v %v", out, err)
	}
	if got, err := os.ReadFile(statusPath); err != nil || string(got) != string(after) {
		t.Fatal("fixture postcondition changed")
	}

	// Losing process custody cannot be reconciled by reporting unstarted or
	// minting a postcondition. Use an independent synthetic intent.
	spent, started, closed = false, false, false
	run = func(context.Context, BridgePrerequisiteApplyStatement, bridgeDPKGWorkerArtifact, *os.File) (string, bool, error) {
		return "", true, errBridgeInstallOwnerUnconfirmed
	}
	if out, err := dispatch(good); !errors.Is(err, errBridgeInstallOwnerUnconfirmed) ||
		out.State != BridgeApplyPossibleEffectHold || closed || out.ClosureSHA256 != "" {
		t.Fatalf("uncertain child invented closure: %+v %v", out, err)
	}
}

func TestBridgeInstallMountProofRequiresPrivateProc(t *testing.T) {
	r := "15 1 0:1 / / rw - ext4 /dev/root rw\n"
	p := "99 15 0:7 / /proc rw - proc proc rw\n"
	for name, raw := range map[string]string{
		"shared":  strings.Replace(r, "rw -", "rw shared:2 -", 1) + p,
		"slave":   r + strings.Replace(p, "rw -", "rw master:5 -", 1),
		"oldproc": r + strings.Replace(p, "- proc", "- tmpfs", 1),
		"missing": r,
	} {
		if bridgePrivateInstallMounts(raw) {
			t.Fatal(fmt.Sprintf("unqualified namespace accepted: %s", name))
		}
	}
	if !bridgePrivateInstallMounts(r + p) {
		t.Fatal("independently private mount proof was refused")
	}
}

func TestBridgeRetainedInstallClosureOnlyRecoversExactOriginal(t *testing.T) {
	statement := BridgePrerequisiteApplyStatement{AttemptSHA256: strings.Repeat("a", 64), PlanSHA256: strings.Repeat("b", 64),
		BeforeStatusSHA256: strings.Repeat("c", 64)}
	prior, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	verified := BridgePrerequisiteApplyResult{State: BridgeApplyVerifiedFiniteClosure, AttemptSHA256: statement.AttemptSHA256,
		PlanSHA256: statement.PlanSHA256, AfterStatusSHA256: strings.Repeat("f", 64)}
	marshal := func(v BridgePrerequisiteApplyResult) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	verified.ClosureSHA256 = bridgeInstallClosureDigest(statement, marshal(verified))
	read := func(began, closed []byte) func(string) ([]byte, error) {
		return func(name string) ([]byte, error) {
			switch name {
			case statement.AttemptSHA256 + ".started":
				return began, nil
			case statement.AttemptSHA256 + ".closed":
				return closed, nil
			}
			return nil, os.ErrNotExist
		}
	}
	if got, err := bridgeInspectRetainedInstall(t.Context(), statement, read(prior, marshal(verified))); err != nil || got != verified {
		t.Fatalf("exact retained closure was not recovered: %+v %v", got, err)
	}
	for _, bad := range []*BridgePrerequisiteApplyResult{nil, {
		State: BridgeApplyVerifiedFiniteClosure, AttemptSHA256: statement.AttemptSHA256, PlanSHA256: statement.PlanSHA256,
		AfterStatusSHA256: strings.Repeat("d", 64), ClosureSHA256: verified.ClosureSHA256,
	}} {
		var raw []byte
		if bad != nil {
			raw = marshal(*bad)
		}
		if got, err := bridgeInspectRetainedInstall(t.Context(), statement, read(prior, raw)); err == nil ||
			got.State != BridgeApplyPossibleEffectHold || got.ClosureSHA256 != "" {
			t.Fatalf("missing or changed closure was accepted: %+v %v", got, err)
		}
	}
}
