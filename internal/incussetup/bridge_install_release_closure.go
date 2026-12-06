package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
)

const (
	BridgeInstallReleaseClosureProtocol = "garm-debian-bridge-install-release-closure/v1"
	bridgeInstallReleaseMaxManifest     = 64 << 10
	bridgeInstallReleaseMaxAsset        = 256 << 20
	bridgeInstallReleaseMaxAssets       = 128
	bridgeInstallReleaseMaxTotal        = 512 << 20
)

var ErrBridgeInstallReleaseClosure = errors.New("Debian bridge installer release inventory withheld")

// BridgeInstallReleaseAsset describes one exact offline input or output.
// Logical names are canonical manifest IDs, never host paths supplied to an
// executable. RuntimePath is an inventory-only intended filesystem name.
type BridgeInstallReleaseAsset struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	RuntimePath string `json:"runtime_path,omitempty"`
	Size        int64  `json:"size"`
	Mode        uint32 `json:"mode"`
	SHA256      string `json:"sha256"`
}

// A trigger relationship identifies the exact interested package version
// and postinst, not just a trigger name or an instruction to process pending
// work. Any actual or transitive activation outside the reviewed closure is
// an error for a future lock-owning installer. This does not run a trigger.
type BridgeInstallReleaseTrigger struct {
	Name          string `json:"name"`
	Owner         string `json:"owner"`
	Architecture  string `json:"architecture"`
	Version       string `json:"version"`
	PostinstAsset string `json:"postinst_asset"`
}

// BridgeInstallReleaseClosure describes a checked release candidate for one
// exact package on one exact reviewed target-image family. It makes no claim
// about a live machine or whether the proposed dpkg patch achieves the guard.
type BridgeInstallReleaseClosure struct {
	Protocol                  string                        `json:"protocol"`
	Package                   string                        `json:"package"`
	Architecture              string                        `json:"architecture"`
	Version                   string                        `json:"version"`
	VerifiedInputSHA256       string                        `json:"verified_input_sha256"`
	TargetImageManifestSHA256 string                        `json:"target_image_manifest_sha256"`
	DPKGVersion               string                        `json:"dpkg_version"`
	Assets                    []BridgeInstallReleaseAsset   `json:"assets"`
	Triggers                  []BridgeInstallReleaseTrigger `json:"triggers"`
	ExpiresAt                 time.Time                     `json:"expires_at"`
}

type BridgeInstallReleaseClosureEnvelope struct {
	Statement BridgeInstallReleaseClosure `json:"statement"`
	Signature []byte                      `json:"signature"`
}

func (c BridgeInstallReleaseClosure) SigningBytes() []byte {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	return append([]byte(BridgeInstallReleaseClosureProtocol+"\x00"), raw...)
}

// Commissioning inputs must be independently pinned, never copied from the
// candidate envelope by the validator or inferred from a host probe.
type BridgeInstallReleaseClosureTrust struct {
	Reviewer                  ed25519.PublicKey
	DPKGVersion               string
	TargetImageManifestSHA256 string
}

// BridgeInstallReleaseAssetBytes represents an already opened, stable,
// offline artifact snapshot. The caller owns provenance and immutability of
// these descriptors. This verifier does not open paths, fork tools, unpack
// archives, touch a dpkg database, or follow any target trust chain.
type BridgeInstallReleaseAssetBytes struct {
	Content io.ReaderAt
	Mode    uint32
}

// BridgeInstallReleaseInspection exposes only validated content digests.
// It deliberately cannot be converted into an approval, runtime lease,
// package-state evidence or manifest consumed by the target dispatcher.
type BridgeInstallReleaseInspection struct {
	manifestSHA256 string
	inputSHA256    string
	assetCount     int
	triggerCount   int
}

func (i BridgeInstallReleaseInspection) ManifestSHA256() string { return i.manifestSHA256 }
func (i BridgeInstallReleaseInspection) InputSHA256() string    { return i.inputSHA256 }
func (i BridgeInstallReleaseInspection) AssetCount() int        { return i.assetCount }
func (i BridgeInstallReleaseInspection) TriggerCount() int      { return i.triggerCount }

var bridgeInstallReleaseID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,126}$`)
var bridgeInstallReleaseRuntime = regexp.MustCompile(`^/[a-zA-Z0-9/:._+-]{1,511}$`)
var bridgeInstallReleasePackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,126}$`)
var bridgeInstallReleaseTriggerName = regexp.MustCompile(`^[a-zA-Z0-9/][a-zA-Z0-9/._+-]{0,255}$`)

// VerifyBridgeInstallReleaseClosure is a source/release gate, not a runtime
// safety proof. Independently reviewing binary control (including generated
// snippets), all runtime dependencies, and the closed trigger graph remains
// mandatory. Verifying a signed inventory does not establish its exhaustiveness.
func VerifyBridgeInstallReleaseClosure(ctx context.Context, raw []byte, input VerifiedBridgeDependencyInput, trust BridgeInstallReleaseClosureTrust, assets map[string]BridgeInstallReleaseAssetBytes, now time.Time) (BridgeInstallReleaseInspection, error) {
	var none BridgeInstallReleaseInspection
	reject := ErrBridgeInstallReleaseClosure
	if ctx == nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > bridgeInstallReleaseMaxManifest || !input.valid(now) ||
		len(trust.Reviewer) != ed25519.PublicKeySize || bytes.Equal(trust.Reviewer, make([]byte, ed25519.PublicKeySize)) ||
		!bridgeCanonicalSHA256(trust.TargetImageManifestSHA256) || !pkgVersion.MatchString(trust.DPKGVersion) {
		return none, reject
	}
	var doc BridgeInstallReleaseClosureEnvelope
	if json.Unmarshal(raw, &doc) != nil {
		return none, reject
	}
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(canonical, raw) || len(doc.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(trust.Reviewer, doc.Statement.SigningBytes(), doc.Signature) {
		return none, reject
	}
	s := doc.Statement
	row := input.Package()
	if s.Protocol != BridgeInstallReleaseClosureProtocol || s.Package != "dnsmasq-base" || s.Package != row.Name ||
		s.Architecture != "amd64" || row.Architecture != s.Architecture || s.Version != row.Version || s.VerifiedInputSHA256 != input.DocumentSHA256() ||
		s.TargetImageManifestSHA256 != trust.TargetImageManifestSHA256 || s.DPKGVersion != trust.DPKGVersion ||
		!now.Before(s.ExpiresAt) || len(s.Assets) == 0 || len(s.Assets) > bridgeInstallReleaseMaxAssets || len(s.Assets) != len(assets) ||
		s.Triggers == nil || len(s.Triggers) > bridgeInstallReleaseMaxAssets {
		return none, reject
	}
	if until, ok := input.ValidUntil(); ok && s.ExpiresAt.After(until) {
		return none, reject
	}

	roles := map[string]int{}
	files := map[string]BridgeInstallReleaseAsset{}
	destinations := map[string]bool{}
	var total int64
	for i, a := range s.Assets {
		if (i > 0 && s.Assets[i-1].Name >= a.Name) || !bridgeInstallReleaseID.MatchString(a.Name) ||
			a.Size <= 0 || a.Size > bridgeInstallReleaseMaxAsset || !bridgeCanonicalSHA256(a.SHA256) ||
			a.Mode > 0777 || a.Mode&0022 != 0 || !bridgeInstallReleaseRole(a) {
			return none, reject
		}
		if a.RuntimePath != "" {
			if destinations[a.RuntimePath] {
				return none, reject
			}
			destinations[a.RuntimePath] = true
		}
		roles[a.Role]++
		files[a.Name] = a
		total += a.Size
		if total > bridgeInstallReleaseMaxTotal {
			return none, reject
		}
		if a.Role == "deb_archive" && (a.SHA256 != row.SHA256 || a.Size != row.Size) {
			return none, reject
		}
		if a.Role == "target_image_manifest" && a.SHA256 != s.TargetImageManifestSHA256 {
			return none, reject
		}
	}
	for _, role := range []string{"deb_archive", "binary_control_inventory", "dnsmasq_postinst", "dpkg_source", "dpkg_guard_patch", "build_recipe", "guarded_dpkg", "target_image_manifest", "runtime_inventory", "dpkg_config_policy", "target_state_policy", "trigger_interest_snapshot"} {
		if roles[role] != 1 {
			return none, reject
		}
	}
	// Exact lexical order by (trigger, interested package, architecture) is
	// required, preventing multiple versions/handlers for one interest.
	if roles["runtime_binary"] == 0 || roles["runtime_library"] == 0 || roles["runtime_config"] == 0 {
		return none, reject
	}
	referenced := map[string]bool{}
	owners := map[string]string{}
	last := ""
	for _, tr := range s.Triggers {
		key := tr.Name + "\x00" + tr.Owner + "\x00" + tr.Architecture
		if key <= last || !bridgeInstallReleaseTriggerName.MatchString(tr.Name) || (strings.HasPrefix(tr.Name, "/") && (tr.Name == "/" || path.Clean(tr.Name) != tr.Name)) ||
			!bridgeInstallReleasePackage.MatchString(tr.Owner) || (tr.Architecture != "amd64" && tr.Architecture != "all") ||
			!pkgVersion.MatchString(tr.Version) || files[tr.PostinstAsset].Role != "trigger_postinst" ||
			files[tr.PostinstAsset].RuntimePath != bridgeInstallReleaseTriggerScript(tr.Owner, tr.Architecture, files[tr.PostinstAsset].RuntimePath) {
			return none, reject
		}
		owner := tr.Owner + "\x00" + tr.Architecture
		handler := tr.Version + "\x00" + tr.PostinstAsset
		if previous, ok := owners[owner]; ok && previous != handler {
			return none, reject
		}
		owners[owner] = handler
		last = key
		referenced[tr.PostinstAsset] = true
	}
	if len(referenced) != roles["trigger_postinst"] {
		return none, reject
	}
	for _, a := range s.Assets {
		v, ok := assets[a.Name]
		if !ok || v.Content == nil || v.Mode != a.Mode || !bridgeInstallReleaseMeasure(ctx, v.Content, a) {
			return none, reject
		}
	}
	if ctx.Err() != nil {
		return none, reject
	}
	sum := sha256.Sum256(raw)
	return BridgeInstallReleaseInspection{manifestSHA256: hex.EncodeToString(sum[:]), inputSHA256: s.VerifiedInputSHA256, assetCount: len(s.Assets), triggerCount: len(s.Triggers)}, nil
}

func bridgeInstallReleaseRole(a BridgeInstallReleaseAsset) bool {
	switch a.Role {
	case "deb_archive", "binary_control_inventory", "dnsmasq_postinst", "dpkg_source", "dpkg_guard_patch", "build_recipe", "guarded_dpkg", "target_image_manifest", "runtime_inventory", "dpkg_config_policy", "target_state_policy", "trigger_interest_snapshot":
		return a.RuntimePath == "" && ((a.Role != "dnsmasq_postinst" && a.Role != "guarded_dpkg") || a.Mode&0100 != 0)
	case "runtime_binary", "runtime_library", "runtime_config", "trigger_postinst":
		return a.RuntimePath != "" && path.Clean(a.RuntimePath) == a.RuntimePath && bridgeInstallReleaseRuntime.MatchString(a.RuntimePath) &&
			((a.Role != "runtime_binary" && a.Role != "trigger_postinst") || a.Mode&0100 != 0)
	default:
		return false
	}
}

// The architecture-qualified filename is optional in dpkg's info directory.
// Either canonical spelling identifies only that exact interested package.
func bridgeInstallReleaseTriggerScript(owner, arch, p string) string {
	canonical := "/var/lib/dpkg/info/" + owner
	if p == canonical+".postinst" {
		return p
	}
	return canonical + ":" + arch + ".postinst"
}

func bridgeInstallReleaseMeasure(ctx context.Context, r io.ReaderAt, a BridgeInstallReleaseAsset) bool {
	h := sha256.New()
	buf := make([]byte, 32<<10)
	for off := int64(0); off < a.Size; {
		if ctx.Err() != nil {
			return false
		}
		step := min(int64(len(buf)), a.Size-off)
		n, err := r.ReadAt(buf[:step], off)
		if int64(n) != step || (err != nil && (err != io.EOF || off+step != a.Size)) {
			return false
		}
		_, _ = h.Write(buf[:n])
		off += step
	}
	var extra [1]byte
	n, err := r.ReadAt(extra[:], a.Size)
	return n == 0 && err == io.EOF && ctx.Err() == nil && hex.EncodeToString(h.Sum(nil)) == a.SHA256
}
