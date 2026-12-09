//go:build linux

package protectedinit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func mintTestControlPlaneCA(t *testing.T, domains []string, critical bool, maxPathZero bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: "garm-dir-runner-control-plane-ca"},
		NotBefore:                   now.Add(-time.Minute),
		NotAfter:                    now.Add(time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              maxPathZero,
		PermittedDNSDomainsCritical: critical,
		PermittedDNSDomains:         domains,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestVerifyScopedControlPlaneCAPEM(t *testing.T) {
	now := time.Now().UTC()
	good := mintTestControlPlaneCA(t, []string{"actions.githubusercontent.com"}, true, true)
	if err := VerifyScopedControlPlaneCAPEM(good, now); err != nil {
		t.Fatalf("valid Name-Constrained control-plane CA rejected: %v", err)
	}
	exactHosts := mintTestControlPlaneCA(t, []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com"}, true, true)
	if err := VerifyScopedControlPlaneCAPEM(exactHosts, now); err != nil {
		t.Fatalf("valid exact-host control-plane CA rejected: %v", err)
	}

	// Unconstrained general-purpose CA MUST be rejected!
	unconstrained := mintTestControlPlaneCA(t, nil, false, true)
	if err := VerifyScopedControlPlaneCAPEM(unconstrained, now); err == nil {
		t.Fatal("unconstrained CA accepted")
	}
	// Non-critical Name Constraints MUST be rejected!
	nonCritical := mintTestControlPlaneCA(t, []string{"actions.githubusercontent.com"}, false, true)
	if err := VerifyScopedControlPlaneCAPEM(nonCritical, now); err == nil {
		t.Fatal("non-critical Name Constraints accepted")
	}
	// Broad domain (github.com or com) MUST be rejected!
	tooBroad := mintTestControlPlaneCA(t, []string{"github.com"}, true, true)
	if err := VerifyScopedControlPlaneCAPEM(tooBroad, now); err == nil {
		t.Fatal("broad github.com CA accepted")
	}
	// Sub-CA capable cert MUST be rejected!
	subCA := mintTestControlPlaneCA(t, []string{"actions.githubusercontent.com"}, true, false)
	if err := VerifyScopedControlPlaneCAPEM(subCA, now); err == nil {
		t.Fatal("non-leaf-only CA accepted")
	}
}

func TestBuildRunnerEnvAndManifestRoundtripWithMediation(t *testing.T) {
	caPEM := mintTestControlPlaneCA(t, []string{"actions.githubusercontent.com"}, true, true)
	m := &protectedboot.ControlPlaneMediation{
		ProtocolProfile:     protectedboot.PinnedRunnerProtocolProfile,
		RunnerArch:          "x64",
		RunnerArchiveSHA256: protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
		WorkflowLane:        protectedboot.WorkflowLaneControlledTest,
		AllowedWorkflowIDs:  []int64{40},
		ProxyURL:            "http://10.200.1.1:9443",
		CAPath:              protectedboot.ControlPlaneCAPath,
		CASHA256:            protectedboot.Hash(caPEM),
		ControlPlaneHosts:   []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com"},
		NoProxy:             "localhost,127.0.0.1",
	}
	env, err := buildRunnerEnv("/run/garm-capacity/runner", m)
	if err != nil {
		t.Fatalf("buildRunnerEnv failed: %v", err)
	}
	for _, want := range []string{
		"HTTPS_PROXY=http://10.200.1.1:9443",
		"https_proxy=http://10.200.1.1:9443",
		"NO_PROXY=localhost,127.0.0.1",
		"SSL_CERT_FILE=/etc/garm-capacity/broker-control-plane-ca.pem",
		"SSL_CERT_DIR=/nonexistent",
	} {
		if !slices.Contains(env, want) {
			t.Fatalf("missing expected env %q in %v", want, env)
		}
	}

	// Shared CI arbitrary workflows MUST be rejected!
	shared := protectedboot.CloneMediation(m)
	shared.WorkflowLane = protectedboot.WorkflowLaneSharedCI
	if _, err := buildRunnerEnv("/run/garm-capacity/runner", shared); !errors.Is(err, protectedboot.ErrCredentialIsolationRequired) {
		t.Fatalf("shared CI lane not refused in buildRunnerEnv: %v", err)
	}

	// Verify parseBoot preserves exact Mediation binding.
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("a", 64), "bin/Runner.Listener.dll": strings.Repeat("b", 64)}
	raw, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{InitSHA256: strings.Repeat("c", 64), LauncherSHA256: strings.Repeat("c", 64), BundleDigest: protectedboot.Hash(raw), RunnerRelease: protectedboot.PinnedRunnerRelease, UID: 1001, GID: 1001, Files: files}
	jit := jitFixture(`{"agentName":"runner-1","workFolder":"_work","ephemeral":true,"disableUpdate":true}`)
	p := protectedboot.Payload{Version: protectedboot.Version, RunnerName: "runner-1", Image: img, JIT: string(jit), Mediation: m}
	binding := protectedboot.Binding{DomainID: strings.Repeat("d", 64), PolicyDigest: strings.Repeat("e", 64), ResourceID: "11111111-1111-4111-8111-111111111111", ImageFingerprint: strings.Repeat("f", 64)}
	mat, err := protectedboot.Materialize(p, binding)
	if err != nil {
		t.Fatal(err)
	}
	parsed, gotP, err := parseBoot(mat[0].Data, mat[1].Data)
	if err != nil || parsed.Mediation == nil || gotP.Mediation == nil || parsed.Mediation.ProxyURL != m.ProxyURL {
		t.Fatalf("parseBoot lost mediation: parsed=%+v err=%v", parsed.Mediation, err)
	}
}
