//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type tier2BridgeDependencyArchiveConfig struct {
	Package      string `json:"package"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
	ArchiveFile  string `json:"archive_file"`
	SHA256       string `json:"sha256"`
}

type tier2BridgePrivateConfig struct {
	TargetID                 string                               `json:"target_id"`
	Target                   incussetup.Target                    `json:"target"`
	TargetMachineIDSHA256    string                               `json:"target_machine_id_sha256"`
	Endpoint                 string                               `json:"endpoint"`
	ServerLeafSHA256         string                               `json:"server_leaf_sha256"`
	ClientCertificateFile    string                               `json:"client_certificate_file"`
	ClientKeyFile            string                               `json:"client_key_file"`
	InputFile                string                               `json:"input_file"`
	InputSHA256              string                               `json:"input_sha256"`
	ArchiveFile              string                               `json:"archive_file"`
	DependencyArchives       []tier2BridgeDependencyArchiveConfig `json:"dependency_archives,omitempty"`
	ConfinedEffectsFile      string                               `json:"confined_effects_file,omitempty"`
	ConfinedEffectsSHA256    string                               `json:"confined_effects_sha256,omitempty"`
	WitnessPublicKey         []byte                               `json:"witness_public_key"`
	WitnessSourceCommit      string                               `json:"witness_source_commit"`
	WitnessArtifactSHA256    string                               `json:"witness_artifact_sha256"`
	WitnessIsolationSHA256   string                               `json:"witness_isolation_sha256"`
	WitnessExpiresAt         time.Time                            `json:"witness_expires_at"`
	ApprovalKeyFile          string                               `json:"approval_key_file"`
	InstallerSHA256          string                               `json:"installer_sha256"`
	InstallerIsolationSHA256 string                               `json:"installer_isolation_sha256"`
}

type tier2BridgeBackend struct {
	config           tier2BridgePrivateConfig
	binding          string
	input            incussetup.VerifiedBridgeDependencyInput
	confinedManifest *incussetup.BridgeConfinedEffectManifest
	depArchives      []incussetup.BoundedBridgePackageArchive
	witnessTrust     incussetup.BridgePrerequisiteWorkerTrust
	identity         tls.Certificate
	approvalKey      ed25519.PrivateKey
	exchange         func(context.Context, string, tls.Certificate, string, incussetup.BridgeTargetRequest) (incussetup.BridgeTargetResponse, error)
}

var tier2BridgeTargetID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func loadTier2BridgeBackend(path string) (*tier2BridgeBackend, error) {
	return loadTier2BridgeBackendAt(path, time.Now(), uint32(os.Geteuid()))
}

func loadTier2BridgeBackendAt(path string, now time.Time, owner uint32) (*tier2BridgeBackend, error) {
	if path == "" {
		return nil, nil
	}
	refusal := adminview.ErrConfiguration
	raw, err := readTier2BridgeFile(path, 64<<10, owner, nil)
	var c tier2BridgePrivateConfig
	if err != nil || !decodeTier2BridgeConfig(raw, &c) {
		return nil, refusal
	}
	endpoint, e := netip.ParseAddrPort(c.Endpoint)
	key, hostOK := tier2BridgeTargetKey(c.Target)
	admin, adminOK := tier2BridgeSSHPin(c.Target.AdminFingerprint)
	if !tier2BridgeTargetID.MatchString(c.TargetID) || !hostOK || !adminOK ||
		bytes.Equal(key, admin) || e != nil || endpoint.String() != c.Endpoint || endpoint.Port() == 0 ||
		endpoint.Addr().Zone() != "" || endpoint.Addr().Is4In6() || (!endpoint.Addr().IsPrivate() && !endpoint.Addr().IsLoopback()) ||
		!tier2BridgePin(c.TargetMachineIDSHA256, 32) || !tier2BridgePin(c.ServerLeafSHA256, 32) || !tier2BridgePin(c.InputSHA256, 32) ||
		!tier2BridgePin(c.WitnessArtifactSHA256, 32) || !tier2BridgePin(c.WitnessSourceCommit, 20) ||
		c.WitnessIsolationSHA256 != incussetup.BridgePrerequisiteWorkerIsolationSHA256() ||
		!tier2BridgePin(c.InstallerSHA256, 32) || c.InstallerIsolationSHA256 != incussetup.BridgePrerequisiteInstallIsolationSHA256() ||
		!now.Before(c.WitnessExpiresAt) || len(c.WitnessPublicKey) != ed25519.PublicKeySize || bytes.Equal(c.WitnessPublicKey, make([]byte, ed25519.PublicKeySize)) {
		return nil, refusal
	}
	inputRaw, err := readTier2BridgeFile(c.InputFile, 16<<10, owner, nil)
	if err != nil {
		return nil, refusal
	}
	input, err := incussetup.DecodeVerifiedBridgeDependencyInput(inputRaw, c.InputSHA256, now)
	if err != nil || input.Package().Architecture != "amd64" {
		return nil, refusal
	}
	packageRow := input.Package()
	if _, err := readTier2BridgeFile(c.ArchiveFile, 64<<20, owner, &packageRow); err != nil {
		return nil, refusal
	}
	var confinedManifest *incussetup.BridgeConfinedEffectManifest
	if c.ConfinedEffectsFile != "" || c.ConfinedEffectsSHA256 != "" {
		if c.ConfinedEffectsFile == "" || !tier2BridgePin(c.ConfinedEffectsSHA256, 32) {
			return nil, refusal
		}
		manifestRaw, err := readTier2BridgeFile(c.ConfinedEffectsFile, 64<<10, owner, nil)
		if err != nil {
			return nil, refusal
		}
		confinedManifest, err = incussetup.DecodeBridgeConfinedEffectManifest(manifestRaw, c.ConfinedEffectsSHA256)
		if err != nil {
			return nil, refusal
		}
	}
	var depArchives []incussetup.BoundedBridgePackageArchive
	if len(c.DependencyArchives) > 16 {
		return nil, refusal
	}
	for _, dep := range c.DependencyArchives {
		if dep.Package == "" || dep.Architecture != "amd64" || dep.Version == "" || !tier2BridgePin(dep.SHA256, 32) {
			return nil, refusal
		}
		depRaw, err := readTier2BridgeFile(dep.ArchiveFile, 64<<20, owner, nil)
		if err != nil || tier2BridgeDigest(depRaw) != dep.SHA256 {
			return nil, refusal
		}
		depArchives = append(depArchives, incussetup.BoundedBridgePackageArchive{
			Package: dep.Package, Architecture: dep.Architecture, Version: dep.Version,
			ArchiveSHA256: dep.SHA256, ArchiveBytes: depRaw,
		})
	}
	cert, err := readTier2BridgeFile(c.ClientCertificateFile, 8<<10, owner, nil)
	if err != nil {
		return nil, refusal
	}
	clientKey, err := readTier2BridgeFile(c.ClientKeyFile, 8<<10, owner, nil)
	if err != nil {
		return nil, refusal
	}
	defer clear(clientKey)
	identity, err := tls.X509KeyPair(cert, clientKey)
	if err != nil || len(identity.Certificate) != 1 || identity.Leaf == nil {
		return nil, refusal
	}
	leaf := identity.Leaf
	clientPub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		!tier2BridgeClientEKU(leaf) || tier2BridgeDigest(leaf.Raw) == c.ServerLeafSHA256 {
		return nil, refusal
	}
	approval, err := readTier2BridgeFile(c.ApprovalKeyFile, ed25519.PrivateKeySize, owner, nil)
	if err != nil || len(approval) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(approval[:ed25519.SeedSize]), approval) {
		clear(approval)
		return nil, refusal
	}
	approvalKey := ed25519.PrivateKey(approval)
	approvalPub := approvalKey.Public().(ed25519.PublicKey)
	witnessPub := ed25519.PublicKey(bytes.Clone(c.WitnessPublicKey))
	// Compare SSH fingerprints with every enrolled Ed25519 credential as
	// well, because a TLS certificate and SSH public key encode roles
	// differently even when backed by exactly the same key.
	used := [][]byte{key, admin}
	for _, pub := range []ed25519.PublicKey{clientPub, approvalPub, witnessPub} {
		sshKey, err := ssh.NewPublicKey(pub)
		var fingerprint []byte
		if err == nil {
			fingerprint, _ = tier2BridgeSSHPin(ssh.FingerprintSHA256(sshKey))
		}
		if len(fingerprint) != sha256.Size {
			clear(approval)
			return nil, refusal
		}
		for _, old := range used {
			if bytes.Equal(old, fingerprint) {
				clear(approval)
				return nil, refusal
			}
		}
		used = append(used, fingerprint)
	}
	// Journal identity deliberately survives ports/certificates/aliases changing:
	// unresolved physical holds must not disappear on a route or role rotation.
	route := []byte("garm-bridge-setup-physical-target/v1\x00" + c.TargetMachineIDSHA256)

	return &tier2BridgeBackend{config: c, binding: tier2BridgeDigest(route), input: input,
		confinedManifest: confinedManifest, depArchives: depArchives,
		identity: identity, approvalKey: approvalKey,
		witnessTrust: incussetup.BridgePrerequisiteWorkerTrust{PublicKey: witnessPub, MachineIDSHA256: c.TargetMachineIDSHA256, WorkerSourceCommit: c.WitnessSourceCommit, WorkerArtifactSHA256: c.WitnessArtifactSHA256, WorkerIsolationSHA256: c.WitnessIsolationSHA256, ExpiresAt: c.WitnessExpiresAt},
		exchange:     incussetup.ExchangeBridgeTarget}, nil
}

func (b *tier2BridgeBackend) TargetID() string                                      { return b.config.TargetID }
func (b *tier2BridgeBackend) Binding() string                                       { return b.binding }
func (b *tier2BridgeBackend) ReviewInput() incussetup.VerifiedBridgeDependencyInput { return b.input }

func (b *tier2BridgeBackend) MatchesTarget(target incussetup.Target) bool {
	if b == nil {
		return false
	}
	key, ok := tier2BridgeTargetKey(target)
	pinned, _ := tier2BridgeTargetKey(b.config.Target)
	t := b.config.Target
	return ok && bytes.Equal(key, pinned) && target.Address == t.Address && target.Port == t.Port &&
		target.User == t.User && target.AdminFingerprint == t.AdminFingerprint
}

// Inspect creates a review only for this selected route, never an approval.
// The returned closures capture an immutable copy of the exact witness and
// challenge. In particular, browser JSON cannot reconstruct a dispatch.
func (b *tier2BridgeBackend) Inspect(ctx context.Context, target incussetup.Target, review incussetup.BridgeDependencyReview, now time.Time) (adminview.BridgeSetupReview, error) {
	var empty adminview.BridgeSetupReview
	reject := incussetup.ErrBridgePrerequisiteEvidence
	if ctx == nil || ctx.Err() != nil || !b.MatchesTarget(target) {
		return empty, reject
	}
	t := b.config.Target
	pinned, _ := tier2BridgeTargetKey(t)

	challenge, ok := review.PrerequisiteWitnessChallenge(now, b.config.TargetMachineIDSHA256)
	if !ok || challenge.Host.Target.ID != b.TargetID() || challenge.Host.Target.Address != t.Address ||
		challenge.Host.Target.Port != t.Port || challenge.Host.Target.AdminUser != t.User ||
		challenge.Host.Target.AdminKeyFingerprint != t.AdminFingerprint ||
		challenge.Host.Target.HostKeyFingerprint != "SHA256:"+base64.RawStdEncoding.EncodeToString(pinned) ||
		challenge.InputSHA256 != b.input.DocumentSHA256() || challenge.ArchiveSHA256 != b.input.Package().SHA256 {
		return empty, reject
	}
	scope, cancel := context.WithDeadline(ctx, challenge.ExpiresAt)
	defer cancel()
	request := incussetup.BridgeTargetRequest{Protocol: incussetup.BridgeTargetProtocol, Method: "produce", Challenge: &challenge}
	response, err := b.call(scope, request)
	if err != nil || response.Status != "ok" {
		return empty, reject
	}
	signed := bytes.Clone(response.Witness)
	evidence, err := incussetup.VerifyBridgePrerequisiteEvidence(scope, review, b.config.ArchiveFile, signed, b.witnessTrust)
	if err != nil {
		return empty, reject
	}
	plan, err := evidence.FreezePlan(t, time.Now())
	if err != nil {
		return empty, reject
	}
	pkg := evidence.Package()
	effectSummary, effectRefusal, err := incussetup.InspectBridgeClosureEffects(
		b.config.ArchiveFile, pkg.Name, pkg.Architecture, pkg.Version, pkg.Archive.ArchiveSHA256,
		b.depArchives, b.confinedManifest,
	)
	if err != nil {
		return empty, reject
	}
	if effectRefusal != nil {
		// Fail closed before issuing approval or dispatch authority: surface
		// the exact reviewed refusal code and archive effect summary.
		summaryCopy := effectSummary
		return adminview.BridgeSetupReview{
			Plan:          plan,
			EffectSummary: &summaryCopy,
			Refusal:       effectRefusal,
		}, nil
	}
	summaryCopy := effectSummary
	return adminview.BridgeSetupReview{
		Plan:          plan,
		EffectSummary: &summaryCopy,
		Approve: func(attempt string, now time.Time) (incussetup.BridgePrerequisiteApplyApproval, error) {
			var out incussetup.BridgePrerequisiteApplyApproval
			if now.UnixMilli() >= evidence.ExpiresAt().UnixMilli() {
				return out, reject
			}
			statement, err := evidence.NewApplyStatement(plan, attempt, b.config.InstallerSHA256, b.config.InstallerIsolationSHA256, evidence.ExpiresAt(), now)
			if err != nil {
				return out, err
			}
			return incussetup.BridgePrerequisiteApplyApproval{Statement: statement, Signature: ed25519.Sign(b.approvalKey, statement.SigningBytes())}, nil
		},
		Dispatch: func(ctx context.Context, approval incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
			s := approval.Statement
			out := incussetup.BridgePrerequisiteApplyResult{State: incussetup.BridgeApplyPossibleEffectHold, AttemptSHA256: s.AttemptSHA256, PlanSHA256: s.PlanSHA256}
			if ctx == nil || ctx.Err() != nil {
				return out, reject
			}
			now := time.Now()
			expiry := time.UnixMilli(s.ExpiresUnixMS)
			expected, err := evidence.NewApplyStatement(plan, s.AttemptSHA256, b.config.InstallerSHA256, b.config.InstallerIsolationSHA256, expiry, now)
			if err != nil || expected != s || !ed25519.Verify(b.approvalKey.Public().(ed25519.PublicKey), s.SigningBytes(), approval.Signature) {
				return out, reject
			}
			scope, cancel := context.WithDeadline(ctx, expiry)
			defer cancel()
			r, err := b.call(scope, incussetup.BridgeTargetRequest{Protocol: incussetup.BridgeTargetProtocol, Method: "dispatch", Challenge: &challenge, Witness: signed, Approval: &approval})
			if err != nil || r.Status != "ok" || r.Result == nil {
				return out, incussetup.ErrBridgeTargetExchange
			}
			return *r.Result, nil
		},
	}, nil
}

func (b *tier2BridgeBackend) Receipt(ctx context.Context, approval incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
	s := approval.Statement
	out := incussetup.BridgePrerequisiteApplyResult{State: incussetup.BridgeApplyPossibleEffectHold, AttemptSHA256: s.AttemptSHA256, PlanSHA256: s.PlanSHA256}
	if s.MachineIDSHA256 != b.config.TargetMachineIDSHA256 {
		return out, incussetup.ErrBridgeTargetExchange
	}
	// Receipt does not renew or re-sign the historical original approval.
	// Historical authority is authenticated independently by the target owner.
	r, err := b.call(ctx, incussetup.BridgeTargetRequest{Protocol: incussetup.BridgeTargetProtocol, Method: "receipt", Approval: &approval})
	if err != nil || r.Status != "ok" || r.Result == nil {
		return out, incussetup.ErrBridgeTargetExchange
	}
	return *r.Result, nil
}

func (b *tier2BridgeBackend) call(ctx context.Context, req incussetup.BridgeTargetRequest) (incussetup.BridgeTargetResponse, error) {
	return b.exchange(ctx, b.config.Endpoint, b.identity, b.config.ServerLeafSHA256, req)
}

func tier2BridgeTargetKey(t incussetup.Target) ([]byte, bool) {
	key, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || !t.Valid() || key.Type() != ssh.KeyAlgoED25519 {
		return nil, false
	}
	return tier2BridgeSSHPin(ssh.FingerprintSHA256(key))
}

func tier2BridgeSSHPin(s string) ([]byte, bool) {
	raw, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return raw, strings.HasPrefix(s, "SHA256:") && err == nil && len(raw) == sha256.Size && !bytes.Equal(raw, make([]byte, sha256.Size))
}
func tier2BridgePin(s string, n int) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == n && hex.EncodeToString(raw) == s && !bytes.Equal(raw, make([]byte, n))
}
func tier2BridgeDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func tier2BridgeClientEKU(c *x509.Certificate) bool {
	for _, eku := range c.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

// Owner-only stable local files, protected ancestors, no symlink, special
// device, hardlink or mutable cross-user ancestor. Study package metadata and
// digest by streaming, without retaining the archive in the gateway heap.
func readTier2BridgeFile(path string, limit int64, owner uint32, pkg *incussetup.VerifiedBridgePackage) ([]byte, error) {
	bad := adminview.ErrConfiguration
	if len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, bad
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		var m unix.Stat_t
		if unix.Lstat(dir, &m) != nil || m.Mode&unix.S_IFMT != unix.S_IFDIR || m.Mode&0022 != 0 || (m.Uid != 0 && m.Uid != owner) {
			return nil, bad
		}
		if dir == "/" {
			break
		}
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, bad
	}
	f := os.NewFile(uintptr(fd), "private-bridge-input")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0077 != 0 || before.Uid != owner ||
		before.Nlink != 1 || before.Size <= 0 || before.Size > limit {
		return nil, bad
	}
	lr := io.LimitReader(f, limit+1)
	var raw []byte
	if pkg == nil {
		raw, err = io.ReadAll(lr)
		if err == nil && int64(len(raw)) != before.Size {
			err = bad
		}
	} else {
		h := sha256.New()
		var size int64
		size, err = io.Copy(h, lr)
		if err == nil && (size != before.Size || size != pkg.Size || hex.EncodeToString(h.Sum(nil)) != pkg.SHA256) {
			err = bad
		}
	}
	if err != nil || unix.Fstat(fd, &after) != nil || before.Ino != after.Ino || before.Dev != after.Dev || before.Size != after.Size ||
		before.Uid != after.Uid || before.Mode != after.Mode || before.Nlink != after.Nlink || before.Ctim != after.Ctim || before.Mtim != after.Mtim {
		clear(raw)
		return nil, bad
	}
	return raw, nil
}

func decodeTier2BridgeConfig(raw []byte, out *tier2BridgePrivateConfig) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var scan func(int) bool
	scan = func(depth int) bool {
		if depth > 8 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				k, ok := key.(string)
				k = strings.ToLower(k)
				if err != nil || !ok || seen[k] || !scan(depth+1) {
					return false
				}
				seen[k] = true
			}
		case '[':
			for d.More() {
				if !scan(depth + 1) {
					return false
				}
			}
		default:
			return false
		}
		_, err = d.Token()
		return err == nil
	}
	if !scan(0) || d.Decode(new(any)) != io.EOF {
		return false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}
