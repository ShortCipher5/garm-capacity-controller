package incussetup

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const (
	bridgeDependencyPlanProtocol = "incus-bridge-dependency/debian13/v1"
	bridgeDependencyPlanRoot     = "dnsmasq-base"
	bridgeDependencyPlanMaxRows  = 48
	bridgeDependencyPlanMaxAge   = 5 * time.Minute
)

var (
	ErrBridgeDependencyPlan   = errors.New("invalid or stale Incus bridge dependency plan")
	bridgeTargetIDPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	bridgePackageNamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	bridgeArchitecturePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	bridgeEpochPattern        = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	bridgeUpstreamPattern     = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~-]*$`)
	bridgeRevisionPattern     = regexp.MustCompile(`^[0-9A-Za-z.+~]+$`)
)

// DebianBridgeArchivePin describes reviewed metadata. These strings cannot
// authenticate an archive, an index, a signature, a signer, or its freshness.
type DebianBridgeArchivePin struct {
	Suite         string `json:"suite"`
	ReleaseSHA256 string `json:"release_sha256"`
	IndexSHA256   string `json:"index_sha256"`
	ArchiveSHA256 string `json:"archive_sha256"`
}

type BridgePackageState string

const (
	BridgePackageAbsent    BridgePackageState = "absent"
	BridgePackageInstalled BridgePackageState = "installed"
)

type BridgePackageAction string

const (
	BridgePackageInstall BridgePackageAction = "install"
	BridgePackageKeep    BridgePackageAction = "keep"
)

// BridgeDependencyPackage describes exactly one package in the reviewed
// projection. RequiredBy selects one parent edge toward dnsmasq-base, not a
// claim that the actual APT dependency graph was complete. An installer must
// derive the projection from independently authenticated metadata and compare
// its exact marked transaction using the package-manager lock before writes.
type BridgeDependencyPackage struct {
	Name          string                 `json:"name"`
	Architecture  string                 `json:"architecture"`
	RequiredBy    string                 `json:"required_by"`
	Before        BridgePackageState     `json:"before"`
	BeforeVersion string                 `json:"before_version"`
	Action        BridgePackageAction    `json:"action"`
	Version       string                 `json:"version"`
	Archive       DebianBridgeArchivePin `json:"archive"`
}

// BridgeDaemonObservation is data to bind to a review, not proof of a live
// Incus daemon. The future caller must authenticate this through the exact
// configured SSH host and the Incus daemon's local Unix-socket observation.
type BridgeDaemonObservation struct {
	State             string `json:"state"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Version           string `json:"version"`
}

// BridgeDependencyPlanInput belongs to the trusted planning caller only.
// The target must come from the existing privileged static setup allowlist;
// this package does not enroll a host or authorize a credential.
type BridgeDependencyPlanInput struct {
	TargetID           string
	Target             Target
	RecipeSHA256       string
	ObservationNonce   string
	Daemon             BridgeDaemonObservation
	NativeArchitecture string
	ObservedAt         time.Time
	ExpiresAt          time.Time
	Packages           []BridgeDependencyPackage
}

type bridgePlanTarget struct {
	ID                  string `json:"id"`
	Address             string `json:"address"`
	Port                uint16 `json:"port"`
	AdminUser           string `json:"admin_user"`
	HostKeyFingerprint  string `json:"host_key_fingerprint"`
	AdminKeyFingerprint string `json:"admin_key_fingerprint"`
}

type bridgeDependencyCanonical struct {
	Protocol           string                    `json:"protocol"`
	Target             bridgePlanTarget          `json:"target"`
	RecipeSHA256       string                    `json:"recipe_sha256"`
	ObservationNonce   string                    `json:"observation_nonce"`
	Daemon             BridgeDaemonObservation   `json:"daemon"`
	NativeArchitecture string                    `json:"native_architecture"`
	ObservedAt         time.Time                 `json:"observed_at"`
	ExpiresAt          time.Time                 `json:"expires_at"`
	Packages           []BridgeDependencyPackage `json:"packages"`
}

// BridgeDependencyPlan is an immutable, canonical review document. A valid
// value proves shape and binding only; it never establishes authorization,
// dispatch, package/source verification, or a successful change. It has no
// active reader, writer, journal, or subprocess integration.
type BridgeDependencyPlan struct {
	body       string
	digest     string
	observedAt time.Time
	expiresAt  time.Time
}

// FreezeBridgeDependencyPlan validates and copies the complete scoped package
// projection. The zero value is invalid. Review time is a wall-clock bound;
// future sides of a privileged call also need their own monotonic deadline.
func FreezeBridgeDependencyPlan(in BridgeDependencyPlanInput, now time.Time) (BridgeDependencyPlan, error) {
	var empty BridgeDependencyPlan
	observed, expires := in.ObservedAt.UTC(), in.ExpiresAt.UTC()
	if observed.Year() < 1970 || expires.Year() > 9999 || !observed.Before(expires) ||
		expires.Sub(observed) > bridgeDependencyPlanMaxAge || now.Before(observed) || !now.Before(expires) ||
		!bridgeTargetIDPattern.MatchString(in.TargetID) || len(in.Target.HostKey) > 16384 || !in.Target.Valid() ||
		!bridgeCanonicalSHA256(in.RecipeSHA256) || !bridgeCanonicalSHA256(in.ObservationNonce) ||
		in.Daemon.State != "pristine_missing_dnsmasq" || !bridgeCanonicalSHA256(in.Daemon.CertificateSHA256) ||
		len(in.Daemon.Version) > 80 || !simpleVersion.MatchString(in.Daemon.Version) ||
		!(strings.HasPrefix(in.Daemon.Version, "6.") || strings.HasPrefix(in.Daemon.Version, "7.")) ||
		in.NativeArchitecture == "all" || in.NativeArchitecture == "any" ||
		!bridgeArchitecturePattern.MatchString(in.NativeArchitecture) {
		return empty, ErrBridgeDependencyPlan
	}
	host, err := hostbootstrap.PublicKey(in.Target.HostKey)
	if err != nil || !bridgeSSHFingerprint(in.Target.AdminFingerprint) {
		return empty, ErrBridgeDependencyPlan
	}
	hostFingerprint := ssh.FingerprintSHA256(host)
	if in.Target.AdminFingerprint == hostFingerprint {
		return empty, ErrBridgeDependencyPlan
	}
	rows, ok := bridgeDependencyRows(in.Packages, in.NativeArchitecture)
	if !ok {
		return empty, ErrBridgeDependencyPlan
	}
	// Project only setup identity: future connector settings are out of scope
	// and this package-only operation grants no permission to apply them.
	canonical := bridgeDependencyCanonical{
		Protocol: bridgeDependencyPlanProtocol,
		Target: bridgePlanTarget{
			ID: in.TargetID, Address: in.Target.Address, Port: in.Target.Port, AdminUser: in.Target.User,
			HostKeyFingerprint: hostFingerprint, AdminKeyFingerprint: in.Target.AdminFingerprint,
		},
		RecipeSHA256: in.RecipeSHA256, ObservationNonce: in.ObservationNonce, Daemon: in.Daemon,
		NativeArchitecture: in.NativeArchitecture, ObservedAt: observed, ExpiresAt: expires, Packages: rows,
	}
	body, err := json.Marshal(canonical)
	if err != nil {
		return empty, ErrBridgeDependencyPlan
	}
	sum := sha256.Sum256(body)
	return BridgeDependencyPlan{body: string(body), digest: hex.EncodeToString(sum[:]), observedAt: observed, expiresAt: expires}, nil
}

// CanonicalJSON exposes immutable review data, never a host's raw key or credentials.
func (p BridgeDependencyPlan) CanonicalJSON() string { return p.body }

// ReviewDigest pins the exact v1 review content, including its operation and window.
func (p BridgeDependencyPlan) ReviewDigest() string { return p.digest }

func (p BridgeDependencyPlan) Current(now time.Time) bool {
	return p.digest != "" && !now.Before(p.observedAt) && now.Before(p.expiresAt)
}

func bridgeDependencyRows(in []BridgeDependencyPackage, arch string) ([]BridgeDependencyPackage, bool) {
	if len(in) == 0 || len(in) > bridgeDependencyPlanMaxRows {
		return nil, false
	}
	parent := make(map[string]string, len(in))
	archives := make(map[string]struct{}, len(in))
	for _, pkg := range in {
		if !bridgePackageNamePattern.MatchString(pkg.Name) || (pkg.Architecture != arch && pkg.Architecture != "all") ||
			!bridgeDebianVersion(pkg.Version) {
			return nil, false
		}
		if _, exists := parent[pkg.Name]; exists {
			return nil, false
		}
		if pkg.Name == bridgeDependencyPlanRoot {
			if pkg.RequiredBy != "" || pkg.Action != BridgePackageInstall || pkg.Architecture != arch {
				return nil, false
			}
		} else if !bridgePackageNamePattern.MatchString(pkg.RequiredBy) {
			return nil, false
		}
		parent[pkg.Name] = pkg.RequiredBy
		switch pkg.Action {
		case BridgePackageKeep:
			if pkg.Before != BridgePackageInstalled || pkg.BeforeVersion != pkg.Version || pkg.Archive != (DebianBridgeArchivePin{}) {
				return nil, false
			}
		case BridgePackageInstall:
			if pkg.Before != BridgePackageAbsent || pkg.BeforeVersion != "" || !bridgeArchivePin(pkg.Archive) ||
				pkg.Name == "dnsmasq" || pkg.Name == "dnsmasq-base-lua" ||
				pkg.Name == "incus" || strings.HasPrefix(pkg.Name, "incus-") ||
				pkg.Name == "lxd" || strings.HasPrefix(pkg.Name, "lxd-") {
				return nil, false
			}
			if _, duplicate := archives[pkg.Archive.ArchiveSHA256]; duplicate {
				return nil, false
			}
			archives[pkg.Archive.ArchiveSHA256] = struct{}{}
		default:
			// No upgrade, downgrade, removal, reinstall, repair, or unknown state.
			return nil, false
		}
	}
	if _, ok := parent[bridgeDependencyPlanRoot]; !ok {
		return nil, false
	}
	// Require a complete parent path in this projection for every row; reject
	// stale names, disconnected additions and cycles with a bounded walk.
	for name := range parent {
		for hops := 0; name != bridgeDependencyPlanRoot; hops++ {
			next, ok := parent[name]
			if !ok || hops >= len(parent) {
				return nil, false
			}
			name = next
		}
	}
	rows := append([]BridgeDependencyPackage(nil), in...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows, true
}

func bridgeArchivePin(p DebianBridgeArchivePin) bool {
	switch p.Suite {
	case "trixie", "trixie-updates", "trixie-security", "trixie-backports":
		return bridgeCanonicalSHA256(p.ReleaseSHA256) && bridgeCanonicalSHA256(p.IndexSHA256) && bridgeCanonicalSHA256(p.ArchiveSHA256)
	default:
		return false
	}
}

func bridgeCanonicalSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(raw) == s && strings.Trim(s, "0") != ""
}

func bridgeSSHFingerprint(s string) bool {
	if len(s) != 50 || !strings.HasPrefix(s, "SHA256:") {
		return false
	}
	value := s[len("SHA256:"):]
	raw, err := base64.RawStdEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == sha256.Size && base64.RawStdEncoding.EncodeToString(raw) == value
}

// Validate spelling, not Debian version ordering or dependency semantics.
func bridgeDebianVersion(v string) bool {
	if len(v) == 0 || len(v) > 80 {
		return false
	}
	if epoch, rest, ok := strings.Cut(v, ":"); ok {
		if !bridgeEpochPattern.MatchString(epoch) {
			return false
		}
		v = rest
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		if !bridgeRevisionPattern.MatchString(v[i+1:]) {
			return false
		}
		v = v[:i]
	}
	return bridgeUpstreamPattern.MatchString(v)
}
