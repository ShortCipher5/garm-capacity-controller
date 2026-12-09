package protectedboot

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// PinnedRunnerRelease is the exact stock actions/runner release reviewed
	// and currently accepted by GitHub Actions for the controlled test lane
	// (actions/runner v2.338.2, published 2026-10-26).
	PinnedRunnerRelease = "2.338.2"

	// PinnedRunnerProtocolProfilePrefix binds the stock actions/runner protocol
	// family (V2 broker /session + /message + /acknowledge + /acquirejob +
	// /completejob and V1 fallback) to an explicitly reviewed stock release.
	PinnedRunnerProtocolProfilePrefix = "github-actions-jit-v2-v1/"

	// PinnedRunnerProtocolProfile is the exact reviewed protocol profile paired
	// with PinnedRunnerRelease. Unknown or older releases stay held.
	PinnedRunnerProtocolProfile = PinnedRunnerProtocolProfilePrefix + PinnedRunnerRelease

	// PinnedRunnerArchiveSHA256LinuxX64 is the official SHA-256 digest of
	// actions-runner-linux-x64-2.338.2.tar.gz from actions/runner v2.338.2.
	PinnedRunnerArchiveSHA256LinuxX64 = "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"

	// PinnedRunnerArchiveSHA256LinuxARM64 is the official SHA-256 digest of
	// actions-runner-linux-arm64-2.338.2.tar.gz from actions/runner v2.338.2.
	PinnedRunnerArchiveSHA256LinuxARM64 = "670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945"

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

	// ErrUnapprovedRunnerRelease is returned whenever a runner release,
	// architecture, archive checksum, or protocol profile does not match the
	// exact reviewed and GitHub-accepted actions/runner pin.
	ErrUnapprovedRunnerRelease = errors.New("unapproved actions/runner release or archive pin; unknown versions remain held")
)

// ApprovedRunnerArchive describes an exact reviewed stock actions/runner
// release tarball accepted for the controlled test lane, including its
// upstream publication timestamp and reviewed registration/runtime cutoff
// timestamps (after which re-review is mandatory).
type ApprovedRunnerArchive struct {
	Release              string
	Arch                 string
	Filename             string
	SHA256               string
	PublishedAt          time.Time
	RegistrationNotAfter time.Time
	RuntimeNotAfter      time.Time
}

var (
	pinnedRunner23382PublishedAt = time.Date(2026, 10, 26, 14, 45, 12, 0, time.UTC)
	// Explicit review cutoff for v2.338.2 (latest release as of 2026-12-09 with no
	// upstream deprecation notice published yet). Preflight also checks live
	// GitHub /actions/runners/downloads and any earlier operator-supplied cutoff.
	pinnedRunner23382ReviewNotAfter = time.Date(2027, 4, 26, 0, 0, 0, 0, time.UTC)
)

// ApprovedRunnerArchiveFor returns the exact pinned actions/runner archive
// metadata if and only if (release, arch) matches the reviewed current pin.
// Unknown or deprecated versions (including older 2.321.0) are refused.
func ApprovedRunnerArchiveFor(release, arch string) (ApprovedRunnerArchive, error) {
	if release != PinnedRunnerRelease {
		return ApprovedRunnerArchive{}, ErrUnapprovedRunnerRelease
	}
	switch arch {
	case "x64":
		return ApprovedRunnerArchive{
			Release:              PinnedRunnerRelease,
			Arch:                 "x64",
			Filename:             "actions-runner-linux-x64-" + PinnedRunnerRelease + ".tar.gz",
			SHA256:               PinnedRunnerArchiveSHA256LinuxX64,
			PublishedAt:          pinnedRunner23382PublishedAt,
			RegistrationNotAfter: pinnedRunner23382ReviewNotAfter,
			RuntimeNotAfter:      pinnedRunner23382ReviewNotAfter,
		}, nil
	case "arm64":
		return ApprovedRunnerArchive{
			Release:              PinnedRunnerRelease,
			Arch:                 "arm64",
			Filename:             "actions-runner-linux-arm64-" + PinnedRunnerRelease + ".tar.gz",
			SHA256:               PinnedRunnerArchiveSHA256LinuxARM64,
			PublishedAt:          pinnedRunner23382PublishedAt,
			RegistrationNotAfter: pinnedRunner23382ReviewNotAfter,
			RuntimeNotAfter:      pinnedRunner23382ReviewNotAfter,
		}, nil
	default:
		return ApprovedRunnerArchive{}, ErrUnapprovedRunnerRelease
	}
}

// ControlPlaneMediation binds the pinned stock Runner.Listener to the enrolled
// host-side per-runner intake broker over narrowly scoped TLS trust.
// CAPEM (when present) carries only the public per-runner Name-Constrained CA
// certificate (never a private key) so DeliverBootstrap can install and verify
// /etc/garm-capacity/broker-control-plane-ca.pem inside the stopped guest.
type ControlPlaneMediation struct {
	ProtocolProfile     string   `json:"protocol_profile"`
	RunnerArch          string   `json:"runner_arch"`
	RunnerArchiveSHA256 string   `json:"runner_archive_sha256"`
	WorkflowLane        string   `json:"workflow_lane"`
	AllowedWorkflowIDs  []int64  `json:"allowed_workflow_ids,omitempty"`
	ProxyURL            string   `json:"proxy_url"`
	CAPath              string   `json:"ca_path"`
	CASHA256            string   `json:"ca_sha256"`
	CAPEM               string   `json:"ca_pem,omitempty"`
	ControlPlaneHosts   []string `json:"control_plane_hosts"`
	NoProxy             string   `json:"no_proxy"`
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

// ValidateMediation enforces strict pinning of the reviewed runner release,
// archive digest, protocol profile, controlled-test-lane workflow separation,
// private host proxy endpoint, narrowly scoped CA path/digest, and runner
// control-plane host allowlist.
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
	archive, err := ApprovedRunnerArchiveFor(runnerRelease, m.RunnerArch)
	if err != nil {
		return err
	}
	if m.ProtocolProfile != PinnedRunnerProtocolProfile || m.RunnerArchiveSHA256 != archive.SHA256 {
		return ErrUnapprovedRunnerRelease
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
	if m.CAPEM != "" {
		if len(m.CAPEM) > 16384 || strings.Contains(m.CAPEM, "PRIVATE KEY") || Hash([]byte(m.CAPEM)) != m.CASHA256 {
			return ErrPayload
		}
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

// CapsulePeer derives the only guest address from the authenticated proxy
// endpoint. The guardian owns the first address of this two-host /30.
func CapsulePeer(m *ControlPlaneMediation) (netip.Addr, error) {
	if m == nil {
		return netip.Addr{}, ErrPayload
	}
	u, err := url.Parse(m.ProxyURL)
	if err != nil || u.Scheme != "http" {
		return netip.Addr{}, ErrPayload
	}
	broker, err := netip.ParseAddr(u.Hostname())
	if err != nil || !broker.Is4() || !broker.IsPrivate() ||
		netip.PrefixFrom(broker, 30).Masked().Addr().Next() != broker {
		return netip.Addr{}, ErrPayload
	}
	return broker.Next(), nil
}
