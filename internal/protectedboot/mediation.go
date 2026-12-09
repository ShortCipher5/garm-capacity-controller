package protectedboot

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	// PinnedRunnerProtocolProfilePrefix binds the stock actions/runner protocol
	// family (V2 broker /message + /acquirejob + /completejob and V1 fallback)
	// to an explicitly reviewed stock actions/runner release.
	PinnedRunnerProtocolProfilePrefix = "github-actions-jit-v2-v1/"

	// ControlPlaneCAPath is the fixed root-owned path inside the guest where
	// the narrowly scoped, Name-Constrained per-runner broker CA PEM is mounted.
	// System TLS stores (/etc/ssl/certs) are never modified.
	ControlPlaneCAPath = "/etc/garm-capacity/broker-control-plane-ca.pem"

	// WorkflowLaneControlledTest restricts execution to explicitly pinned test
	// workflow IDs for controlled two-repo cap-1 qualification.
	WorkflowLaneControlledTest = "controlled_test_lane"

	// WorkflowLaneSharedCI represents arbitrary shared-CI workflows, which
	// require listener/worker credential isolation not enforced by stock
	// actions/runner (same UID 1001 shares .credentials_rsaparams).
	WorkflowLaneSharedCI = "shared_ci_arbitrary_workflows"
)

var (
	// ErrCredentialIsolationRequired is returned whenever arbitrary shared-CI
	// workflows are requested on stock actions/runner without a reviewed
	// listener/worker credential isolation boundary.
	ErrCredentialIsolationRequired = errors.New("arbitrary workflows require reviewed listener/worker credential isolation not enforced by stock actions/runner")
)

// ControlPlaneMediation binds the pinned stock Runner.Listener to the enrolled
// host-side per-runner intake broker over narrowly scoped TLS trust.
type ControlPlaneMediation struct {
	ProtocolProfile    string   `json:"protocol_profile"`
	WorkflowLane       string   `json:"workflow_lane"`
	AllowedWorkflowIDs []int64  `json:"allowed_workflow_ids,omitempty"`
	ProxyURL           string   `json:"proxy_url"`
	CAPath             string   `json:"ca_path"`
	CASHA256           string   `json:"ca_sha256"`
	ControlPlaneHosts  []string `json:"control_plane_hosts"`
	NoProxy            string   `json:"no_proxy"`
}

// AllowedControlPlaneHost reports whether host is strictly within the pinned
// GitHub Actions runner control-plane namespace (never github.com, general
// internet, IP literals, or arbitrary wildcards).
func AllowedControlPlaneHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.ContainsAny(h, "/:@ \t\r\n") {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	switch h {
	case "broker.actions.githubusercontent.com",
		"pipelines.actions.githubusercontent.com",
		"vstoken.actions.githubusercontent.com",
		"results-receiver.actions.githubusercontent.com",
		"*.actions.githubusercontent.com":
		return true
	}
	if strings.HasPrefix(h, "*.") {
		return false
	}
	const suffix = ".actions.githubusercontent.com"
	if !strings.HasSuffix(h, suffix) || len(h) <= len(suffix) {
		return false
	}
	label := strings.TrimSuffix(h, suffix)
	if strings.HasPrefix(label, ".") || strings.HasSuffix(label, ".") || strings.Contains(label, "..") {
		return false
	}
	for _, r := range label {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// ValidateMediation enforces strict pinning of the runner protocol profile,
// controlled-test-lane workflow separation, private host proxy endpoint,
// narrowly scoped CA path/digest, and runner control-plane host allowlist.
func ValidateMediation(m *ControlPlaneMediation, runnerRelease string) error {
	if m == nil {
		return nil
	}
	if m.WorkflowLane == WorkflowLaneSharedCI {
		return ErrCredentialIsolationRequired
	}
	if m.WorkflowLane != WorkflowLaneControlledTest {
		return ErrPayload
	}
	if len(m.AllowedWorkflowIDs) == 0 || len(m.AllowedWorkflowIDs) > 32 {
		return ErrPayload
	}
	var prevID int64
	for _, id := range m.AllowedWorkflowIDs {
		if id <= 0 || id <= prevID {
			return ErrPayload
		}
		prevID = id
	}
	wantProfile := PinnedRunnerProtocolProfilePrefix + runnerRelease
	if runnerRelease == "" || m.ProtocolProfile != wantProfile {
		return ErrPayload
	}
	u, err := url.Parse(m.ProxyURL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ErrPayload
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return ErrPayload
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portStr {
		return ErrPayload
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() || addr.String() != host {
		return ErrPayload
	}
	if m.ProxyURL != "http://"+net.JoinHostPort(addr.String(), portStr) {
		return ErrPayload
	}
	if m.CAPath != ControlPlaneCAPath || !ValidHash(m.CASHA256) {
		return ErrPayload
	}
	if len(m.ControlPlaneHosts) == 0 || len(m.ControlPlaneHosts) > 16 {
		return ErrPayload
	}
	prevHost := ""
	hasBroker := false
	for _, h := range m.ControlPlaneHosts {
		if !AllowedControlPlaneHost(h) || strings.ToLower(h) != h || h <= prevHost {
			return ErrPayload
		}
		if h == "broker.actions.githubusercontent.com" {
			hasBroker = true
		}
		prevHost = h
	}
	if !hasBroker {
		return ErrPayload
	}
	if m.NoProxy != "localhost,127.0.0.1" {
		return ErrPayload
	}
	return nil
}

// CloneMediation deep-copies ControlPlaneMediation.
func CloneMediation(m *ControlPlaneMediation) *ControlPlaneMediation {
	if m == nil {
		return nil
	}
	cp := *m
	cp.AllowedWorkflowIDs = append([]int64(nil), m.AllowedWorkflowIDs...)
	cp.ControlPlaneHosts = append([]string(nil), m.ControlPlaneHosts...)
	return &cp
}
