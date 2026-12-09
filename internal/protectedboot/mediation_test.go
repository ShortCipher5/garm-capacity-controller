package protectedboot

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testJIT(t *testing.T, name string) string {
	t.Helper()
	runner, _ := json.Marshal(map[string]any{
		"agentName":     name,
		"workFolder":    "_work",
		"ephemeral":     true,
		"disableUpdate": true,
	})
	bundle, _ := json.Marshal(map[string]string{
		".runner":                base64.StdEncoding.EncodeToString(runner),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(`{"scheme":"OAuth"}`)),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte(`{"d":"fixture"}`)),
	})
	return base64.StdEncoding.EncodeToString(bundle)
}

func validTestMediation() *ControlPlaneMediation {
	return &ControlPlaneMediation{
		ProtocolProfile:     PinnedRunnerProtocolProfile,
		RunnerArch:          "x64",
		RunnerArchiveSHA256: PinnedRunnerArchiveSHA256LinuxX64,
		WorkflowLane:        WorkflowLaneControlledTest,
		AllowedWorkflowIDs:  []int64{40, 41},
		ProxyURL:            "http://10.200.1.1:9443",
		CAPath:              ControlPlaneCAPath,
		CASHA256:            strings.Repeat("a", 64),
		ControlPlaneHosts: []string{
			"broker.actions.githubusercontent.com",
			"pipelines.actions.githubusercontent.com",
			"vstoken.actions.githubusercontent.com",
		},
		NoProxy: "localhost,127.0.0.1",
	}
}

func TestControlPlaneMediationCodecAndLaneSeparation(t *testing.T) {
	files := map[string]string{
		"bin/Runner.Listener":     strings.Repeat("1", 64),
		"bin/Runner.Listener.dll": strings.Repeat("2", 64),
	}
	rawFiles, _ := json.Marshal(files)
	img := ImageDescriptor{
		InitSHA256:     strings.Repeat("3", 64),
		LauncherSHA256: strings.Repeat("3", 64),
		BundleDigest:   Hash(rawFiles),
		RunnerRelease:  PinnedRunnerRelease,
		UID:            1001,
		GID:            1001,
		Files:          files,
	}
	binding := Binding{
		DomainID:         strings.Repeat("4", 64),
		PolicyDigest:     strings.Repeat("5", 64),
		ResourceID:       "11111111-1111-4111-8111-111111111111",
		ImageFingerprint: strings.Repeat("6", 64),
	}
	p := Payload{
		Version:    Version,
		RunnerName: "runner-controlled-1",
		Image:      img,
		JIT:        testJIT(t, "runner-controlled-1"),
		Mediation:  validTestMediation(),
	}
	mat, err := Materialize(p, binding)
	if err != nil {
		t.Fatalf("valid controlled-test-lane mediation rejected: %v", err)
	}
	if !strings.Contains(string(mat[0].Data), `"workflow_lane":"controlled_test_lane"`) {
		t.Fatalf("materialized manifest missing mediation: %s", mat[0].Data)
	}

	// Arbitrary shared-CI workflows MUST be rejected with ErrCredentialIsolationRequired!
	shared := p
	shared.Mediation = validTestMediation()
	shared.Mediation.WorkflowLane = WorkflowLaneSharedCI
	if _, err := Materialize(shared, binding); !errors.Is(err, ErrCredentialIsolationRequired) {
		t.Fatalf("shared CI arbitrary workflows were not refused: %v", err)
	}

	// Deprecated/unknown runner release (e.g. old 2.321.0 or unknown 2.399.0) MUST stay held!
	for _, oldVer := range []string{"2.321.0", "2.399.0"} {
		old := p
		old.Image.RunnerRelease = oldVer
		old.Mediation = validTestMediation()
		old.Mediation.ProtocolProfile = PinnedRunnerProtocolProfilePrefix + oldVer
		if _, err := Materialize(old, binding); !errors.Is(err, ErrUnapprovedRunnerRelease) {
			t.Fatalf("unapproved runner release %s was not refused with ErrUnapprovedRunnerRelease: %v", oldVer, err)
		}
	}

	// Reject non-control-plane hosts, general wildcards, loopback/public proxy, mismatched release/archive, empty workflow pins, bad NO_PROXY.
	badCases := []struct {
		name string
		mut  func(*ControlPlaneMediation)
	}{
		{"github_com_not_control_plane", func(m *ControlPlaneMediation) {
			m.ControlPlaneHosts = []string{"broker.actions.githubusercontent.com", "github.com"}
		}},
		{"global_wildcard_host", func(m *ControlPlaneMediation) {
			m.ControlPlaneHosts = []string{"*", "broker.actions.githubusercontent.com"}
		}},
		{"loopback_proxy", func(m *ControlPlaneMediation) { m.ProxyURL = "http://127.0.0.1:9443" }},
		{"public_proxy", func(m *ControlPlaneMediation) { m.ProxyURL = "http://8.8.8.8:9443" }},
		{"https_proxy_scheme_invalid", func(m *ControlPlaneMediation) { m.ProxyURL = "https://10.200.1.1:9443" }},
		{"wrong_runner_release_profile", func(m *ControlPlaneMediation) { m.ProtocolProfile = PinnedRunnerProtocolProfilePrefix + "2.399.0" }},
		{"wrong_archive_sha256", func(m *ControlPlaneMediation) { m.RunnerArchiveSHA256 = strings.Repeat("9", 64) }},
		{"unknown_arch", func(m *ControlPlaneMediation) { m.RunnerArch = "riscv64" }},
		{"empty_workflow_pins", func(m *ControlPlaneMediation) { m.AllowedWorkflowIDs = nil }},
		{"unsorted_workflow_pins", func(m *ControlPlaneMediation) { m.AllowedWorkflowIDs = []int64{41, 40} }},
		{"noproxy_bypass", func(m *ControlPlaneMediation) { m.NoProxy = "localhost,127.0.0.1,.actions.githubusercontent.com" }},
		{"wrong_ca_path", func(m *ControlPlaneMediation) { m.CAPath = "/etc/ssl/certs/ca-certificates.crt" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			bad := p
			bad.Mediation = validTestMediation()
			tc.mut(bad.Mediation)
			if _, err := Materialize(bad, binding); err == nil {
				t.Fatalf("case %s unexpectedly accepted", tc.name)
			}
		})
	}
}
