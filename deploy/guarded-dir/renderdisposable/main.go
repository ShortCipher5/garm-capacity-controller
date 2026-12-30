//go:build linux

// renderdisposable renders the shipped guarded-dir configuration templates in
// deploy/guarded-dir/config into a complete two-host disposable example with
// generated fixture credentials and host-measured identities. It never touches
// live Garm, Incus, or GitHub infrastructure: every value is synthetic and the
// produced tree is intended for throwaway hosts and CI only.
//
// The rendered tree is exercised through the real read-only binary entry
// points (owner preflight, custodian/fence/intake/exclusion preflight, onboard
// check, dir acceptance check) by deploy/guarded-dir/test_disposable_example.py.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

const (
	stagedAllocationMarker = "<STAGED-ALLOCATION-JSON>"
	ownerPoolsMarker       = "<OWNER-POLICY-POOLS-JSON>"
)

var leftoverPlaceholder = regexp.MustCompile(`<[A-Za-z0-9][A-Za-z0-9-]+>`)

type certMaterial struct {
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey
	cert   *x509.Certificate
	key    *rsa.PrivateKey
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "renderdisposable:", err)
	os.Exit(1)
}

func deterministicHex32(parts ...string) string {
	sum := sha256.Sum256([]byte("garm-disposable\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	return sha256Hex(raw)
}

func uuidFrom(parts ...string) string {
	sum := sha256.Sum256([]byte("garm-disposable-uuid\x00" + strings.Join(parts, "\x00")))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func writePrivateFile(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fatal(err)
	}
}

func pemEncode(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

func issueCA(commonName string) *certMaterial {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		fatal(err)
	}
	return &certMaterial{caCert: cert, caKey: key, cert: cert, key: key}
}

func issueLeaf(ca *certMaterial, commonName string, isServer bool) *certMaterial {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err)
	}
	usage := x509.ExtKeyUsageClientAuth
	if isServer {
		usage = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if isServer {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2"), net.ParseIP("127.0.0.3"), net.ParseIP("127.0.0.4")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, &key.PublicKey, ca.caKey)
	if err != nil {
		fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		fatal(err)
	}
	return &certMaterial{caCert: ca.caCert, caKey: ca.caKey, cert: cert, key: key}
}

func spkiPin(m *certMaterial) string {
	sum := sha256.Sum256(m.cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func (m *certMaterial) writeCert(path string) {
	writePrivateFile(path, pemEncode("CERTIFICATE", m.cert.Raw))
}

func (m *certMaterial) writeKey(path string) {
	der, err := x509.MarshalPKCS8PrivateKey(m.key)
	if err != nil {
		fatal(err)
	}
	writePrivateFile(path, pemEncode("PRIVATE KEY", der))
}

func (m *certMaterial) writeCA(path string) {
	writePrivateFile(path, pemEncode("CERTIFICATE", m.caCert.Raw))
}

type hostFixture struct {
	peers           map[string]*certMaterial
	name            string
	index           int
	suffix          string
	repoNumericID   int64
	workflowID      int64
	repoUUID        string
	poolUUID        string
	allocation      nativeidentity.DirAllocation
	allocationJSON  string
	policy          nativeapi.PolicySpec
	policyPoolsJSON string
	platform        dircustody.PlatformConfig
	platformPolicy  string
	values          map[string]string
	files           map[string]string
}

func (h *hostFixture) allocationShort() string { return h.allocation.ID[:12] }

const githubAuthority = "github.example"

type renderer struct {
	fourRoutes                          bool
	writerCA, writerServer              *certMaterial
	stockCA, stockServer, stockObserver *certMaterial
	out                                 string
	templates                           string
	hostA                               string
	hostB                               string
	controller                          string
	groupUUID                           string
	expectedRevision                    string
	binDir                              string
	hosts                               map[string]*hostFixture
	order                               []string
}

// requiredInstalledBinaries mirrors qualification/guardeddir REQUIRED_BINARIES.
var requiredInstalledBinaries = []string{
	"capacity-native-domain",
	"capacity-dir-custodian",
	"capacity-dir-fence",
	"capacity-dir-intake-broker",
	"capacity-tier1-writer",
	"capacity-protected-boot",
}

func (r *renderer) revision() string {
	if r.expectedRevision != "" {
		return r.expectedRevision
	}
	if out, err := execGit("rev-parse", "HEAD"); err == nil {
		if rev := strings.TrimSpace(string(out)); validRevision(rev) {
			return rev
		}
	}
	fatal(errors.New("cannot determine expected_revision; pass --expected-revision"))
	return ""
}

func validRevision(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func execGit(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	return cmd.Output()
}

// mapPath rewrites production paths into the disposable fixture root. The
// egress authority pins /etc/garm-dir-egress-authority and keeps real paths;
// CI stages its material onto a disposable host.
func (r *renderer) mapPath(p, configName string) string {
	if configName == "dir-egress-authority" {
		return p
	}
	if strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/var/lib/") || strings.HasPrefix(p, "/usr/libexec/") {
		return filepath.Join(r.out, p)
	}
	return p
}

func (r *renderer) substitute(text string, values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		text = strings.ReplaceAll(text, k, values[k])
	}
	return text
}

// pathValueKeys are JSON keys whose string values are filesystem paths that
// must be redirected into the disposable fixture root.
var pathValueKeys = map[string]bool{
	"ca": true, "certificate": true, "key": true,
	"database": true, "github_config": true, "journal": true, "head_store": true,
	"runtime_manifest": true, "incusd": true, "launcher": true, "runner_image": true,
	"domain_dir": true,
}

func pathValueKey(k string) bool {
	if pathValueKeys[k] {
		return true
	}
	return strings.HasSuffix(k, "_file") || strings.HasSuffix(k, "_directory") ||
		strings.HasSuffix(k, "_dir") || strings.HasSuffix(k, "_path")
}

func (r *renderer) remapValues(v any, configName string) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok && pathValueKey(k) {
				t[k] = r.mapPath(s, configName)
			} else {
				t[k] = r.remapValues(val, configName)
			}
		}
		return t
	case []any:
		for i, val := range t {
			t[i] = r.remapValues(val, configName)
		}
		return t
	default:
		return v
	}
}

func (r *renderer) renderConfig(templateName, configName string, values map[string]string, outName string) string {
	raw, err := os.ReadFile(filepath.Join(r.templates, templateName))
	if err != nil {
		fatal(err)
	}
	text := r.substitute(string(raw), values)
	if leftover := leftoverPlaceholder.FindString(text); leftover != "" {
		fatal(fmt.Errorf("%s: unsubstituted placeholder %s", templateName, leftover))
	}
	var doc any
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	var extra any
	if err := dec.Decode(&doc); err != nil || dec.Decode(&extra) != io.EOF {
		fatal(fmt.Errorf("%s: rendered config does not strictly decode: %v", templateName, err))
	}
	remapped, err := json.MarshalIndent(r.remapValues(doc, configName), "", "  ")
	if err != nil {
		fatal(err)
	}
	path := filepath.Join(r.out, outName)
	writePrivateFile(path, append(remapped, '\n'))
	return path
}

func (r *renderer) buildHost(name, suffix string, index int) *hostFixture {
	h := &hostFixture{name: name, suffix: suffix, index: index, values: map[string]string{}, files: map[string]string{}}
	physical, repo := r.physicalAndRepo(index)
	h.repoNumericID = int64(100000 + (index%2)*10000 + 7)
	h.workflowID = int64(400000 + (index%2)*10000 + 13)
	h.repoUUID = uuidFrom("repo", repo)
	h.poolUUID = uuidFrom("pool", name)

	incusdPath := r.mapPath("/usr/libexec/incus/incusd", "dir-owner")
	launcherPath := r.mapPath("/usr/libexec/garm-capacity/capacity-native-launch", "dir-owner")
	writePrivateFile(incusdPath, []byte("#!/bin/sh\n# disposable fixture incusd\nexit 0\n"))
	writePrivateFile(launcherPath, []byte("#!/bin/sh\n# disposable fixture launcher\nexit 0\n"))
	for _, p := range []string{incusdPath, launcherPath} {
		if err := os.Chmod(p, 0o700); err != nil {
			fatal(err)
		}
	}
	incusdSHA := sha256File(incusdPath)
	launcherSHA := sha256File(launcherPath)

	imageFiles := map[string]string{
		"bin/Runner.Listener":     deterministicHex32(name, "listener"),
		"bin/Runner.Listener.dll": deterministicHex32(name, "listener-dll"),
	}
	filesRaw, err := json.Marshal(imageFiles)
	if err != nil {
		fatal(err)
	}
	pool := nativeapi.Pool{
		StoragePool:      "guarded-dir-pool",
		Bridge:           nativeidentity.DirCapsuleBridge,
		Flavor:           "guarded-small",
		Image:            "guarded-runner-" + protectedboot.PinnedRunnerRelease,
		Fingerprint:      deterministicHex32(name, "image-fingerprint"),
		Type:             "container",
		Arch:             "amd64",
		ExpectedProfiles: []string{"default"},
		ProtectedImage: &protectedboot.ImageDescriptor{
			InitSHA256:     deterministicHex32(name, "init"),
			LauncherSHA256: deterministicHex32(name, "image-launcher"),
			BundleDigest:   protectedboot.Hash(filesRaw),
			RunnerRelease:  protectedboot.PinnedRunnerRelease,
			UID:            1001,
			GID:            1001,
			Files:          imageFiles,
		},
	}
	pools := map[string]nativeapi.Pool{h.poolUUID: pool}
	poolsRaw, err := json.Marshal(pools)
	if err != nil {
		fatal(err)
	}
	h.policyPoolsJSON = string(poolsRaw)

	egressDigest := deterministicHex32(name, "egress-policy")
	policySpec := nativeapi.PolicySpec{
		Version:        nativeapi.GuardedDirPolicyVersion,
		Controller:     r.controller,
		Host:           physical,
		DomainID:       deterministicHex32(name, "domain"),
		NativeSHA256:   incusdSHA,
		LauncherSHA256: launcherSHA,
		ServerVersion:  nativeidentity.DirIncusVersion,
		EgressDigest:   egressDigest,
		Pools:          pools,
	}
	pol, err := nativeapi.NewGuardedDirPolicy(policySpec)
	if err != nil {
		fatal(err)
	}
	policyDigest := pol.Digest()
	h.policy = policySpec
	native := issueLeaf(issueCA("disposable-native-"+name), name, true)
	platformDir := filepath.Join(r.out, "hosts", name, "platform")
	native.writeKey(filepath.Join(platformDir, "base-native.key"))
	native.writeCert(filepath.Join(platformDir, "base-native.pem"))

	loopIndex := uint32(9 + index*2)
	dmMinor := uint32(9 + index*2)
	diskSeq := uint64(33 + index*17)
	birthID := deterministicHex32(name, "birth")
	profileName := "garm-dir-private-daemon-" + name
	profileText := fmt.Sprintf("# disposable apparmor profile for %s\nprofile %s flags=(attach_disconnected,mediate_deleted) {\n  # fixture only\n}\n", name, profileName)
	allocID := deterministicHex32(name, "allocation")
	allocShort := allocID[:12]
	h.allocation = nativeidentity.DirAllocation{
		Version:             nativeidentity.DirStagedAllocationVersion,
		StorageBackend:      nativeidentity.DirStorageBackend,
		ID:                  allocID,
		RequestKey:          allocID,
		Controller:          r.controller,
		RepositoryID:        h.repoUUID,
		GroupID:             r.groupUUID,
		Host:                physical,
		GARMPoolID:          h.poolUUID,
		NativeProject:       "default",
		NativePool:          "guarded-dir-pool",
		NativeServerKey:     spkiPin(native),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + policySpec.DomainID)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + policySpec.DomainID + "\x00default")),
		DomainID:            policySpec.DomainID,
		PolicyDigest:        policyDigest,
		OwnerIncarnation:    deterministicHex32(name, "owner-incarnation"),
		OwnerScopeSHA256:    deterministicHex32(name, "owner-scope"),
		BootID:              uuidFrom("boot", physical),
		KernelRelease:       "6.12.99-disposable",
		MountNamespaceInode: uint64(4026531840 + index),
		BackingDirectory:    nativeidentity.DirMount{MountID: uint64(19 + index*10), Inode: uint64(80 + index*10), DeviceMajor: 253},
		BackingFile:         nativeidentity.DirMount{MountID: uint64(19 + index*10), Inode: uint64(82 + index*10), DeviceMajor: 253},
		SourceDirectory:     nativeidentity.DirMount{MountID: uint64(20 + index*10), Inode: 2, DeviceMajor: 254, DeviceMinor: dmMinor},
		LoopIndex:           loopIndex,
		DiskSequence:        diskSeq,
		DeviceMapper: nativeidentity.DirDeviceMapper{
			Name:          fmt.Sprintf("garm-dir-%s", allocShort),
			UUID:          fmt.Sprintf("GARM-DIR-%s-%08d", strings.ToUpper(allocShort), index),
			DeviceMajor:   254,
			DeviceMinor:   dmMinor,
			DiskSequence:  diskSeq,
			LinearSectors: (10 << 30) >> 9,
		},
		FilesystemUUID: uuidFrom("fs", name),
		AllocatedBytes: 10 << 30,
		StorageLayout:  nativeidentity.DirCapsuleLayout,
	}
	if !h.allocation.Valid() {
		fatal(fmt.Errorf("generated staged allocation for %s is invalid", name))
	}
	allocRaw, err := json.Marshal(h.allocation)
	if err != nil {
		fatal(err)
	}
	h.allocationJSON = string(allocRaw)

	platformCfg := dircustody.PlatformConfig{
		Boundary: "debian13-linux612-apparmor-bpf-cgroup-mntns/v1",
		DaemonDevicePin: nativedevice.DirDaemonPinSpec{
			BirthID:       birthID,
			CgroupPath:    "/sys/fs/cgroup/system.slice/garm-dir-owner.service",
			CgroupInode:   uint64(9000 + index),
			PinPath:       "/sys/fs/bpf/garm-dir/dir-daemon-devices-" + birthID,
			ProgramID:     uint32(700 + index),
			LinkID:        uint32(800 + index),
			ProgramSHA256: nativedevice.DirDaemonProgramSHA256(),
		},
		DaemonAppArmorProfile: profileName,
		AppArmorProfilePath:   "/etc/apparmor.d/" + profileName,
		AppArmorProfileSHA256: sha256Hex([]byte(profileText)),
		LoopReservationDir:    "/var/lib/garm-dir-custody/locks",
	}
	paths := remotedisktelemetry.GuardedDirPaths{
		BackingDirectory: r.mapPath("/var/lib/garm-dir-custody/backing", "dir-owner"),
		BackingFile:      r.mapPath("/var/lib/garm-dir-custody/backing/alloc.img", "dir-owner"),
		SourceDirectory:  r.mapPath("/var/lib/garm-dir-custody/mounts/alloc", "dir-owner"),
	}
	policySHA, err := dircustody.ComputePlatformPolicySHA256(platformCfg, h.allocation, paths)
	if err != nil {
		fatal(err)
	}
	h.platformPolicy = policySHA
	h.platform = platformCfg
	writePrivateFile(r.mapPath(platformCfg.AppArmorProfilePath, "dir-owner"), []byte(profileText))

	roles := []struct {
		role string
		path string
	}{
		{"writer", "/etc/garm-tier1-writer/writer-identity.seed"},
		{"owner-receipt", "/etc/garm-dir-owner/owner-receipt.seed"},
		{"storage-receipt", "/etc/garm-dir-custody/storage-receipt.seed"},
		{"enforcer", "/etc/garm-dir-exclusion-authority/enforcer.seed"},
		{"intake", "/etc/garm-dir-intake-broker/intake-signing.seed"},
		{"continuity", "/etc/garm-dir-egress-authority/continuity.seed"},
	}
	pubKeys := map[string]string{}
	for _, role := range roles {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fatal(err)
		}
		pubKeys[role.role] = hex.EncodeToString(pub)
		writePrivateFile(filepath.Join(r.out, "hosts", name, "roles", role.role, "signer.seed"), []byte(hex.EncodeToString(priv.Seed())+"\n"))
		writePrivateFile(r.mapPath(role.path, "shared"), []byte(hex.EncodeToString(priv.Seed())+"\n"))
	}

	v := h.values
	set := func(k, val string) { v[k] = val }
	set("<LOGICAL-HOST-NAME>", physical)
	set("<CONTROLLER-ID>", r.controller)
	set(stagedAllocationMarker, h.allocationJSON)
	set(ownerPoolsMarker, h.policyPoolsJSON)
	set(`"<REPOSITORY-NUMERIC-ID>"`, fmt.Sprintf("%d", h.repoNumericID))
	set(`"<ALLOWED-WORKFLOW-ID>"`, fmt.Sprintf("%d", h.workflowID))
	set("<REPOSITORY-NUMERIC-ID>", fmt.Sprintf("%d", h.repoNumericID))
	set("<ALLOWED-WORKFLOW-ID>", fmt.Sprintf("%d", h.workflowID))
	set("<64-HEX-DOMAIN-ID>", policySpec.DomainID)
	set("<GARM-REPO-UUID>", h.repoUUID)
	set("<SHARED-GROUP-UUID>", r.groupUUID)
	set("<GARM-POOL-UUID>", h.poolUUID)
	set("<64-HEX-ALLOCATION-ID>", h.allocation.ID)
	set("<64-HEX-INCUS-SERVER-KEY>", h.allocation.NativeServerKey)
	set("<64-HEX-NATIVE-ORIGIN>", h.allocation.NativeOrigin)
	set("<64-HEX-NATIVE-SCOPE>", h.allocation.NativeScope)
	set("<64-HEX-POLICY-DIGEST>", policyDigest)
	set("<64-HEX-OWNER-INCARNATION>", h.allocation.OwnerIncarnation)
	set("<64-HEX-OWNER-SCOPE>", h.allocation.OwnerScopeSHA256)
	set("<HOST-BOOT-UUID>", h.allocation.BootID)
	set("<INNER-EXT4-UUID>", h.allocation.FilesystemUUID)
	set("<64-HEX-BIRTH-ID>", birthID)
	set(`"<CGROUP-INODE>"`, fmt.Sprintf("%d", platformCfg.DaemonDevicePin.CgroupInode))
	set(`"<PROGRAM-ID>"`, fmt.Sprintf("%d", platformCfg.DaemonDevicePin.ProgramID))
	set(`"<LINK-ID>"`, fmt.Sprintf("%d", platformCfg.DaemonDevicePin.LinkID))
	set("<CGROUP-INODE>", fmt.Sprintf("%d", platformCfg.DaemonDevicePin.CgroupInode))
	set("<PROGRAM-ID>", fmt.Sprintf("%d", platformCfg.DaemonDevicePin.ProgramID))
	set("<LINK-ID>", fmt.Sprintf("%d", platformCfg.DaemonDevicePin.LinkID))
	set("<DirDaemonProgramSHA256>", platformCfg.DaemonDevicePin.ProgramSHA256)
	set("<64-HEX-PROFILE-SHA256>", platformCfg.AppArmorProfileSHA256)
	set("<COMPUTED-BY-ComputePlatformPolicySHA256>", h.platformPolicy)
	set("<64-HEX-PLATFORM-POLICY-SHA256>", h.platformPolicy)
	set("<64-HEX-EGRESS-DIGEST>", egressDigest)
	set("<64-HEX-EGRESS-POLICY-DIGEST>", egressDigest)
	set("<64-HEX-NATIVE-BIN-SHA256>", policySpec.NativeSHA256)
	set("<64-HEX-LAUNCHER-BIN-SHA256>", policySpec.LauncherSHA256)
	set("<64-HEX-INCUSD-SHA256>", policySpec.NativeSHA256)
	set("<64-HEX-LAUNCHER-SHA256>", policySpec.LauncherSHA256)
	set("<OWNER>", "garm-disposable")
	set("<TEST-REPO-A>", "disposable-repo-"+repo)
	set("<INDEPENDENT-PRIVATE-ADDRESS>", "10.201.0.1")

	set("<64-HEX-OWNER-ED25519-PUB>", pubKeys["owner-receipt"])
	set("<64-HEX-HOST-A-OWNER-ED25519-PUB>", pubKeys["owner-receipt"])

	set("<64-HEX-STORAGE-ED25519-PUB>", pubKeys["storage-receipt"])
	set("<64-HEX-HOST-A-STORAGE-ED25519-PUB>", pubKeys["storage-receipt"])
	set("<64-HEX-ENFORCER-ED25519-PUB>", pubKeys["enforcer"])
	set("<64-HEX-CUSTODIAN-ED25519-PUB>", pubKeys["storage-receipt"])
	set("<64-HEX-INTAKE-BROKER-A-ED25519-PUB>", pubKeys["intake"])
	set("<64-HEX-EGRESS-AUTHORITY-ED25519-PUB>", pubKeys["continuity"])
	set("<64-HEX-EXACT-ALLOCATION-EGRESS-LEASE>", deterministicHex32(name, "egress-lease"))
	set("<64-HEX-INDEPENDENT-ENFORCEMENT-MANIFEST>", h.platformPolicy)

	head := func(s string) string { return deterministicHex32(name, "head", s) }
	set("<64-HEX-KEEPER-GENESIS>", head("keeper-genesis"))
	set("<64-HEX-ANCHOR-GENESIS>", head("anchor-genesis"))
	set("<64-HEX-EPOCH-1-CHECKPOINT>", head("epoch1"))
	set("<64-HEX-INTAKE-GENESIS>", head("intake-genesis"))
	for _, binding := range []struct{ token, scope string }{
		{"<64-HEX-KEEPER-AUTHORITY>", "keeper-authority"}, {"<64-HEX-KEEPER-SCOPE>", "keeper-scope"}, {"<64-HEX-KEEPER-LINEAGE>", "keeper-lineage"},
		{"<64-HEX-AUTHORITY>", "anchor-authority"}, {"<64-HEX-SCOPE>", "anchor-scope"}, {"<64-HEX-LINEAGE>", "anchor-lineage"},
		{"<64-HEX-FENCE-AUTHORITY>", "fence-authority"}, {"<64-HEX-FENCE-SCOPE>", "fence-scope"}, {"<64-HEX-FENCE-LINEAGE>", "fence-lineage"},
		{"<64-HEX-HEAD-AUTHORITY>", "head-authority"}, {"<64-HEX-HEAD-SCOPE>", "head-scope"}, {"<64-HEX-HEAD-LINEAGE>", "head-lineage"},
		{"<64-HEX-INTAKE-AUTHORITY>", "intake-authority"}, {"<64-HEX-INTAKE-SCOPE>", "intake-scope"}, {"<64-HEX-INTAKE-LINEAGE>", "intake-lineage"},
	} {
		set(binding.token, deterministicHex32(name, binding.scope))
	}
	set("<64-HEX-PER-RUNNER-NAME-CONSTRAINED-CA-SHA256>", deterministicHex32(name, "mediation-ca"))

	// Egress authority fixture pins (the authority pins /etc paths itself;
	// CI stages the material onto a disposable host).
	set("<approved-systemd-nspawn-sha256>", deterministicHex32(name, "nspawn"))
	set("<approved-dir-egress-stage-sha256>", deterministicHex32(name, "egress-stage"))
	set("<approved-incusd-sha256>", incusdSHA)
	set("<one-use-64-hex-lease-id>", deterministicHex32(name, "egress-lease"))
	set("<private-fence-address>", "10.201.0.2")
	set("<private-broker-address>", "10.201.0.1:9451")
	set("<managed-stock-reader-address>", "10.201.0.3:9430")
	set("<exact-stock-provider>", "garm-disposable-provider-"+name)
	set("<exact-installed-LXC-version>", "6.0.2")
	set("<canonical-runtime-manifest-sha256>", deterministicHex32(name, "runtime-manifest"))

	r.hosts[name] = h
	r.order = append(r.order, name)
	return h
}

// certTree generates the fixture PKI for one host and fills the TLS/SPKI
// placeholders. Writer-facing custody/intake cert files carry the host suffix
// so the merged two-host writer config references distinct material.
func (r *renderer) certTree(h *hostFixture) {
	name, sfx := h.name, h.suffix
	v := h.values
	fix := func(p string) string { return r.mapPath(p, "certs") }

	custodyCA := issueCA("garm-disposable-custody-ca-" + name)
	custodySrv := issueLeaf(custodyCA, "custodian-"+name, true)
	ownerClient := issueLeaf(custodyCA, "owner-client-"+name, false)
	readerClient := issueLeaf(custodyCA, "writer-reader-"+name, false)
	leaseClient := issueLeaf(custodyCA, "writer-lease-"+name, false)
	custodyCA.writeCA(fix("/etc/garm-dir-custody/ca.pem"))
	custodySrv.writeCert(fix("/etc/garm-dir-custody/server.pem"))
	custodySrv.writeKey(fix("/etc/garm-dir-custody/server.key"))
	custodyCA.writeCA(fix("/etc/garm-dir-owner/custodian-ca.pem"))
	ownerClient.writeCert(fix("/etc/garm-dir-owner/custodian-owner.pem"))
	ownerClient.writeKey(fix("/etc/garm-dir-owner/custodian-owner.key"))
	v["<64-HEX-CUSTODIAN-A-SPKI>"] = spkiPin(custodySrv)
	v["<64-HEX-CUSTODIAN-SERVER-SPKI>"] = spkiPin(custodySrv)
	v["<64-HEX-OWNER-CLIENT-SPKI>"] = spkiPin(ownerClient)
	v["<64-HEX-READER-CLIENT-SPKI>"] = spkiPin(readerClient)
	v["<64-HEX-OWNER-EXCLUSION-CLIENT-SPKI>"] = spkiPin(ownerClient)
	v["<64-HEX-READER-EXCLUSION-CLIENT-SPKI>"] = spkiPin(readerClient)
	v["<64-HEX-OWNER-SPKI>"] = spkiPin(ownerClient)

	custodyCA.writeCA(fix("/etc/garm-tier1-writer/custody-ca.pem"))
	leaseClient.writeCert(fix("/etc/garm-tier1-writer/custody-lease-" + sfx + ".pem"))
	leaseClient.writeKey(fix("/etc/garm-tier1-writer/custody-lease-" + sfx + ".key"))
	readerClient.writeCert(fix("/etc/garm-tier1-writer/custody-reader-" + sfx + ".pem"))
	readerClient.writeKey(fix("/etc/garm-tier1-writer/custody-reader-" + sfx + ".key"))

	ownerCA := issueCA("garm-disposable-owner-ca-" + name)
	ownerSrv := issueLeaf(ownerCA, "owner-"+name, true)
	ownerCA.writeCA(fix("/etc/garm-dir-owner/ca.pem"))
	ownerSrv.writeCert(fix("/etc/garm-dir-owner/server.pem"))
	ownerSrv.writeKey(fix("/etc/garm-dir-owner/server.key"))

	if r.writerCA == nil {
		r.writerCA = issueCA("garm-disposable-writer-ca")
		r.writerServer = issueLeaf(r.writerCA, "writer", true)
	}
	writerCA, writerSrv := r.writerCA, r.writerServer
	writerClient := issueLeaf(writerCA, "writer-client-"+name, false)
	writerCA.writeCA(fix("/etc/garm-dir-owner/writer-ca.pem"))
	writerClient.writeCert(fix("/etc/garm-dir-owner/owner-to-writer.pem"))
	writerClient.writeKey(fix("/etc/garm-dir-owner/owner-to-writer.key"))
	writerToOwner := issueLeaf(ownerCA, "writer-to-owner-"+name, false)
	v["<64-HEX-WRITER-CLIENT-LEAF>"] = sha256Hex(writerToOwner.cert.Raw)
	v["<64-HEX-OWNER-CLIENT-LEAF>"] = sha256Hex(writerClient.cert.Raw)
	writeWriterTLS := func(base string, ca, client *certMaterial) {
		prefix := "/etc/garm-tier1-writer/" + base
		ca.writeCA(fix(prefix + "-ca-" + sfx + ".pem"))
		client.writeCert(fix(prefix + "-" + sfx + ".pem"))
		client.writeKey(fix(prefix + "-" + sfx + ".key"))
	}
	writeWriterTLS("owner-client", ownerCA, writerToOwner)
	custodyCA.writeCA(fix("/etc/garm-tier1-writer/custody-ca-" + sfx + ".pem"))
	_, createKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fatal(err)
	}
	v["<64-HEX-WRITER-ED25519-PUB>"] = hex.EncodeToString(createKey.Public().(ed25519.PublicKey))
	writePrivateFile(fix("/etc/garm-tier1-writer/create-"+sfx+".seed"), []byte(hex.EncodeToString(createKey.Seed())+"\n"))
	v["<64-HEX-WRITER-SERVER-LEAF>"] = sha256Hex(writerSrv.cert.Raw)
	writerCA.writeCA(fix("/etc/garm-tier1-writer/ca.pem"))
	writerCA.writeCA(fix("/etc/garm-tier1-writer/writer-ca.pem"))
	// A separately pinned owner leaf must already exist in the activation.
	writerClient.writeCert(fix("/etc/garm-dir-lane/" + name + "-owner.pem"))
	writerClient.writeKey(fix("/etc/garm-dir-lane/" + name + "-owner.key"))
	writerSrv.writeCert(fix("/etc/garm-tier1-writer/server.pem"))
	writerSrv.writeKey(fix("/etc/garm-tier1-writer/server.key"))
	writerClient.writeCert(fix("/etc/garm-tier1-writer/owner-to-writer-client.pem"))
	writerClient.writeKey(fix("/etc/garm-tier1-writer/owner-to-writer-client.key"))

	anchorCA := issueCA("garm-disposable-anchor-ca-" + name)
	anchorSrv := issueLeaf(anchorCA, "anchor-"+name, true)
	anchorClient := issueLeaf(anchorCA, "anchor-client-"+name, false)
	anchorCA.writeCA(fix("/etc/garm-dir-custody/anchor-ca.pem"))
	anchorClient.writeCert(fix("/etc/garm-dir-custody/anchor-client.pem"))
	anchorClient.writeKey(fix("/etc/garm-dir-custody/anchor-client.key"))
	v["<64-HEX-ANCHOR-SERVER-SPKI>"] = spkiPin(anchorSrv)
	v["<64-HEX-ANCHOR-CLIENT-SPKI>"] = spkiPin(anchorClient)
	v["<64-HEX-KEEPER-SERVER-SPKI>"] = spkiPin(anchorSrv)
	v["<64-HEX-KEEPER-OWNER-SPKI>"] = spkiPin(anchorClient)
	anchorCA.writeCA(fix("/etc/garm-dir-owner/keeper-ca.pem"))
	anchorClient.writeCert(fix("/etc/garm-dir-owner/keeper-client.pem"))
	anchorClient.writeKey(fix("/etc/garm-dir-owner/keeper-client.key"))

	fenceCA := issueCA("garm-disposable-fence-ca-" + name)
	fenceSrv := issueLeaf(fenceCA, "fence-"+name, true)
	promoterClient := issueLeaf(fenceCA, "fence-promoter-"+name, false)
	platformDir := filepath.Join(r.out, "hosts", name, "platform")
	fenceCA.writeCA(filepath.Join(platformDir, "fence-ca.pem"))
	promoterClient.writeCert(filepath.Join(platformDir, "promoter.pem"))
	promoterClient.writeKey(filepath.Join(platformDir, "promoter.key"))
	writerCA.writeCA(filepath.Join(platformDir, "writer-ca.pem"))
	writerClient.writeCert(filepath.Join(platformDir, "writer.pem"))
	writerClient.writeKey(filepath.Join(platformDir, "writer.key"))
	fenceCA.writeCA(fix("/etc/garm-dir-fence/ca.pem"))
	fenceSrv.writeCert(fix("/etc/garm-dir-fence/server.pem"))
	fenceSrv.writeKey(fix("/etc/garm-dir-fence/server.key"))
	v["<64-HEX-FENCE-A-SPKI>"] = spkiPin(fenceSrv)
	v["<64-HEX-FENCE-SERVER-SPKI>"] = spkiPin(fenceSrv)
	fenceReader := issueLeaf(fenceCA, "writer-fence-reader-"+name, false)
	writeWriterTLS("fence-reader", fenceCA, fenceReader)
	v["<64-HEX-READER-SPKI>"] = spkiPin(fenceReader)
	v["<64-HEX-PROMOTER-SPKI>"] = spkiPin(promoterClient)
	fenceCA.writeCA(fix("/etc/garm-dir-owner/fence-ca.pem"))
	ownerClient.writeCert(fix("/etc/garm-dir-owner/fence-owner.pem"))
	ownerClient.writeKey(fix("/etc/garm-dir-owner/fence-owner.key"))
	fenceCA.writeCA(fix("/etc/garm-dir-exclusion-authority/fence-ca.pem"))
	readerClient.writeCert(fix("/etc/garm-dir-exclusion-authority/fence-reader.pem"))
	readerClient.writeKey(fix("/etc/garm-dir-exclusion-authority/fence-reader.key"))

	intakeCA := issueCA("garm-disposable-intake-ca-" + name)
	intakeSrv := issueLeaf(intakeCA, "intake-"+name, true)
	commissionerClient := issueLeaf(intakeCA, "intake-commissioner-"+name, false)
	intakeCA.writeCA(fix("/etc/garm-dir-intake-broker/ca.pem"))
	intakeSrv.writeCert(fix("/etc/garm-dir-intake-broker/server.pem"))
	intakeSrv.writeKey(fix("/etc/garm-dir-intake-broker/server.key"))
	v["<64-HEX-INTAKE-BROKER-A-SPKI>"] = spkiPin(intakeSrv)
	intakeReader := issueLeaf(intakeCA, "writer-intake-reader-"+name, false)
	v["<64-HEX-WRITER-READER-SPKI>"] = spkiPin(intakeReader)
	intakeCA.writeCA(fix("/etc/garm-tier1-writer/intake-ca-" + sfx + ".pem"))
	v["<64-HEX-WRITER-COMMISSIONER-SPKI>"] = spkiPin(commissionerClient)
	intakeCA.writeCA(fix("/etc/garm-tier1-writer/intake-ca.pem"))
	intakeReader.writeCert(fix("/etc/garm-tier1-writer/intake-reader-" + sfx + ".pem"))
	intakeReader.writeKey(fix("/etc/garm-tier1-writer/intake-reader-" + sfx + ".key"))
	commissionerClient.writeCert(fix("/etc/garm-tier1-writer/intake-commissioner-" + sfx + ".pem"))
	commissionerClient.writeKey(fix("/etc/garm-tier1-writer/intake-commissioner-" + sfx + ".key"))
	intakeCA.writeCA(fix("/etc/garm-dir-owner/intake-ca.pem"))

	continuityCA := issueCA("garm-disposable-continuity-ca-" + name)
	continuitySrv := issueLeaf(continuityCA, "continuity-"+name, true)
	continuityReader := issueLeaf(continuityCA, "writer-continuity-reader-"+name, false)
	writeWriterTLS("egress-reader", continuityCA, continuityReader)
	continuityCA.writeCA(fix("/etc/garm-dir-intake-broker/egress-authority-ca.pem"))
	readerClient.writeCert(fix("/etc/garm-dir-intake-broker/egress-reader.pem"))
	readerClient.writeKey(fix("/etc/garm-dir-intake-broker/egress-reader.key"))
	v["<64-HEX-EGRESS-AUTHORITY-SERVER-SPKI>"] = spkiPin(continuitySrv)
	continuityCA.writeCA(fix("/etc/garm-dir-owner/capsule-ca.pem"))
	ownerClient.writeCert(fix("/etc/garm-dir-owner/capsule-owner.pem"))
	ownerClient.writeKey(fix("/etc/garm-dir-owner/capsule-owner.key"))
	intakeCA.writeCA(fix("/etc/garm-dir-owner/intake-ca.pem"))
	ownerClient.writeCert(fix("/etc/garm-dir-owner/intake-owner.pem"))
	ownerClient.writeKey(fix("/etc/garm-dir-owner/intake-owner.key"))

	exclusionCA := issueCA("garm-disposable-exclusion-ca-" + name)
	exclusionSrv := issueLeaf(exclusionCA, "exclusion-"+name, true)
	exclusionCA.writeCA(fix("/etc/garm-dir-exclusion-authority/ca.pem"))
	exclusionSrv.writeCert(fix("/etc/garm-dir-exclusion-authority/server.pem"))
	exclusionSrv.writeKey(fix("/etc/garm-dir-exclusion-authority/server.key"))
	v["<64-HEX-EXCLUSION-SERVER-SPKI>"] = spkiPin(exclusionSrv)

	if r.stockCA == nil {
		r.stockCA = issueCA("disposable-managed-stock")
		r.stockServer = issueLeaf(r.stockCA, "stock-proxy", true)
		r.stockObserver = issueLeaf(r.stockCA, "read-only-stock-observer", false)
	}
	garmCA, garmSrv := r.stockCA, r.stockServer
	garmCA.writeCA(fix("/etc/garm-tier1-writer/garm-ca.pem"))
	r.stockObserver.writeCert(fix("/etc/garm-tier1-writer/garm-client.pem"))
	r.stockObserver.writeKey(fix("/etc/garm-tier1-writer/garm-client.key"))
	v["<64-HEX-GARM-PROXY-SPKI>"] = spkiPin(garmSrv)

	mediationCA := issueCA("garm-disposable-mediation-ca-" + name)
	mediationCA.writeCA(fix("/etc/garm-dir-intake-broker/broker-control-plane-ca.pem"))
	mediationCA.writeKey(fix("/etc/garm-dir-intake-broker/broker-control-plane-ca.key"))

	// Egress authority TLS material (its decoder pins /etc paths).
	egressCA := issueCA("garm-disposable-egress-ca-" + name)
	egressProof := issueLeaf(egressCA, "egress-proof-"+name, true)
	egressRelay := issueLeaf(egressCA, "egress-relay-"+name, true)
	egressFenceReader := issueLeaf(egressCA, "egress-fence-reader-"+name, false)
	egressStockReader := issueLeaf(egressCA, "egress-stock-reader-"+name, false)
	egressCA.writeCA(fix("/etc/garm-dir-egress-authority/reader-ca.pem"))
	egressProof.writeCert(fix("/etc/garm-dir-egress-authority/proof-server.pem"))
	egressProof.writeKey(fix("/etc/garm-dir-egress-authority/proof-server.key"))
	egressCA.writeCA(fix("/etc/garm-dir-egress-authority/relay-ca.pem"))
	egressRelay.writeCert(fix("/etc/garm-dir-egress-authority/relay-client.pem"))
	egressRelay.writeKey(fix("/etc/garm-dir-egress-authority/relay-client.key"))
	egressCA.writeCA(fix("/etc/garm-dir-egress-authority/fence-reader-ca.pem"))
	egressFenceReader.writeCert(fix("/etc/garm-dir-egress-authority/fence-reader.pem"))
	egressFenceReader.writeKey(fix("/etc/garm-dir-egress-authority/fence-reader.key"))
	egressCA.writeCA(fix("/etc/garm-dir-egress-authority/stock-reader-ca.pem"))
	egressStockReader.writeCert(fix("/etc/garm-dir-egress-authority/stock-reader.pem"))
	egressStockReader.writeKey(fix("/etc/garm-dir-egress-authority/stock-reader.key"))
	v["<broker-continuity-reader-SPKI-sha256>"] = spkiPin(readerClient)
	v["<writer-continuity-reader-SPKI-sha256>"] = spkiPin(readerClient)
	v["<broker-relay-server-SPKI-sha256>"] = spkiPin(egressRelay)
	v["<managed-stock-server-SPKI-sha256>"] = spkiPin(garmSrv)
	v["<fence-server-SPKI-sha256>"] = spkiPin(fenceSrv)

	h.peers = map[string]*certMaterial{"fence-ca": fenceCA, "fence-server": fenceSrv, "fence-reader": fenceReader,
		"custody-ca": custodyCA, "custody-server": custodySrv, "custody-owner": ownerClient, "custody-reader": readerClient, "custody-lease": leaseClient,
		"intake-ca": intakeCA, "intake-server": intakeSrv, "intake-reader": intakeReader, "intake-commissioner": commissionerClient,
		"proof-ca": continuityCA, "proof-server": continuitySrv, "proof-writer": continuityReader,
		"owner-ca": ownerCA, "owner-server": ownerSrv, "owner-writer": writerToOwner, "writer-client": writerClient,
		"exclusion-ca": exclusionCA, "exclusion-server": exclusionSrv,
		"stock-ca": garmCA, "stock-server": garmSrv}
	githubReader := map[string]any{"kind": "garm-disposable-github-reader-fixture", "host": name}
	githubRaw, err := json.Marshal(githubReader)
	if err != nil {
		fatal(err)
	}
	writePrivateFile(fix("/etc/garm-dir-intake-broker/github-reader.json"), githubRaw)
}

func strictDecodeJSON(path string, dst any) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var extra any
	if err := dec.Decode(dst); err != nil || dec.Decode(&extra) != io.EOF {
		fatal(fmt.Errorf("%s does not strictly decode: %v", path, err))
	}
}

func (r *renderer) render() {
	if err := os.MkdirAll(r.out, 0o700); err != nil {
		fatal(err)
	}
	r.hosts = map[string]*hostFixture{}

	var routes []*hostFixture
	for i, name := range r.layoutNames() {
		h := r.buildHost(name, string(rune('a'+i)), i)
		r.certTree(h)
		routes = append(routes, h)
	}

	// Onboarding configs first: the writer admitted_hosts pin the exact
	// onboarding config digest, computed from the rendered bytes through the
	// real dircustody.OnboardingConfig decoder.
	onboardingPaths := map[string]string{}
	for _, h := range routes {
		onbPath := r.renderConfig("dir-onboard.json.template", "dir-onboard", h.values,
			filepath.Join("hosts", h.name, "dir-onboard.json"))
		var onb dircustody.OnboardingConfig
		strictDecodeJSON(onbPath, &onb)
		onboardingPaths[h.name] = onbPath
		h.values["<64-HEX-HOST-A-ONBOARDING-CONFIG-DIGEST>"] = onb.Digest()
	}

	for _, h := range routes {
		dir := filepath.Join("hosts", h.name)
		h.files["owner"] = r.renderConfig("dir-owner.json.template", "dir-owner", h.values, filepath.Join(dir, "dir-owner.json"))
		h.files["custodian"] = r.renderConfig("dir-custodian.json.template", "dir-custodian", h.values, filepath.Join(dir, "dir-custodian.json"))
		h.files["fence"] = r.renderConfig("dir-fence.json.template", "dir-fence", h.values, filepath.Join(dir, "dir-fence.json"))
		h.files["intake"] = r.renderConfig("dir-intake-broker.json.template", "dir-intake-broker", h.values, filepath.Join(dir, "dir-intake-broker.json"))
		h.files["exclusion"] = r.renderConfig("dir-exclusion-authority.json.template", "dir-exclusion-authority", h.values, filepath.Join(dir, "dir-exclusion-authority.json"))
		h.files["egress"] = r.renderConfig("dir-egress-authority.json.template", "dir-egress-authority", h.values, filepath.Join(dir, "dir-egress-authority.json"))
		h.files["acceptance"] = r.renderAcceptance(h)
	}

	writerJobs := r.renderLaneProvisioner()
	r.renderLaneGateway()
	r.renderWriter(writerJobs)
	r.renderWriterOperator()
	r.renderManifest(onboardingPaths)
	r.renderEgressManifestDigests()
	r.renderLaneGenerationServices()
	r.renderRouteInventory()
	r.renderIndex()
}

// acceptanceRecord mirrors cmd/capacity-native-domain dirAcceptanceConfiguration
// (embedding dirObservationConfiguration) field order so the rendered record is
// canonical for readDirPublicRecord.
type acceptanceRecord struct {
	Allocation     nativeidentity.DirAllocation        `json:"allocation"`
	Paths          remotedisktelemetry.GuardedDirPaths `json:"paths"`
	Policy         nativeapi.PolicySpec                `json:"policy"`
	Daemon         string                              `json:"incusd"`
	Launcher       string                              `json:"launcher"`
	RunnerImage    string                              `json:"runner_image"`
	ImageByteLimit int64                               `json:"image_byte_limit"`
}

// ownerForAcceptance extracts exactly the fields the canonical acceptance
// record binds. Unknown fields in the rendered owner config are ignored here;
// the real dir-owner decoder checks them in CI.
type ownerForAcceptance struct {
	Policy         nativeapi.PolicySpec                `json:"policy"`
	Allocation     nativeidentity.DirAllocation        `json:"allocation"`
	Paths          remotedisktelemetry.GuardedDirPaths `json:"paths"`
	Daemon         string                              `json:"incusd"`
	Launcher       string                              `json:"launcher"`
	RunnerImage    string                              `json:"runner_image"`
	ImageByteLimit int64                               `json:"image_byte_limit"`
}

func (r *renderer) renderAcceptance(h *hostFixture) string {
	raw, err := os.ReadFile(h.files["owner"])
	if err != nil {
		fatal(err)
	}
	var owner ownerForAcceptance
	if err := json.Unmarshal(raw, &owner); err != nil {
		fatal(fmt.Errorf("rendered owner config for %s does not decode: %v", h.name, err))
	}
	rec := acceptanceRecord{
		Allocation:     owner.Allocation,
		Paths:          owner.Paths,
		Policy:         owner.Policy,
		Daemon:         owner.Daemon,
		Launcher:       owner.Launcher,
		RunnerImage:    owner.RunnerImage,
		ImageByteLimit: owner.ImageByteLimit,
	}
	recRaw, err := json.Marshal(rec)
	if err != nil {
		fatal(err)
	}
	path := filepath.Join(r.out, "hosts", h.name, "dir-acceptance.json")
	writePrivateFile(path, append(recRaw, '\n'))
	return path
}

// renderLaneProvisioner writes the default-off unattended-replenishment
// daemon config for the disposable example, including the demand_garm
// demand source with the GitHub workflow-definition lookup wired. Values
// are synthetic fixtures; installed deployments replace endpoints, token
// files and TLS material through the same rendering boundary.
func (r *renderer) renderLaneProvisioner() map[string]any {
	// Material for a disposable loopback observer. These credentials never
	// authenticate to an external GitHub or GARM deployment.
	ghCA := issueCA("disposable-workflow-observer")
	ghReader := issueLeaf(ghCA, "disposable-workflow-reader", false)
	ghCA.writeCA(r.mapPath("/etc/garm-dir-lane/github-ca.pem", "lane"))
	ghReader.writeCert(r.mapPath("/etc/garm-dir-lane/github-client.pem", "lane"))
	ghReader.writeKey(r.mapPath("/etc/garm-dir-lane/github-client.key", "lane"))
	repos := []map[string]string{}
	ids := []string{}
	flows := []int64{}
	const githubOrigin = "https://127.0.0.1:9460"
	const githubToken = "disposable-loopback-workflow-fixture\n"
	writerDir := r.mapPath("/etc/garm-tier1-writer", "writer")
	writerReader := demandobserver.Config{
		Enabled: true, IntervalSeconds: 60, MaxBackoffSeconds: 60,
		InitialFrom: time.Now().UTC().Add(-time.Hour), CheckpointPath: filepath.Join(r.out, "var/lib/garm-tier1-writer/github.checkpoint"),
		GitHubEndpoint: githubOrigin, GitHubAuthority: githubAuthority,
		GitHubCAFile: filepath.Join(writerDir, "github-ca.pem"), GitHubTokenFile: filepath.Join(writerDir, "github-reader-token"),
	}
	var writerRepos []demandobserver.CIHealthRepositoryPin
	for _, name := range r.order[:2] {
		h := r.hosts[name]
		repos = append(repos, map[string]string{"garm_id": h.repoUUID, "owner": h.values["<OWNER>"], "name": h.values["<TEST-REPO-A>"]})
		writerReader.Repositories = append(writerReader.Repositories, demandrepair.Repository{GarmID: h.repoUUID, Host: githubAuthority, Owner: h.values["<OWNER>"], Name: h.values["<TEST-REPO-A>"]})
		writerRepos = append(writerRepos, demandobserver.CIHealthRepositoryPin{GarmID: h.repoUUID, GitHubID: h.repoNumericID})
		ids = append(ids, h.repoUUID)
		flows = append(flows, h.workflowID)
	}
	for _, name := range r.order {
		h := r.hosts[name]
		a := h.allocation
		dir := filepath.Join(r.out, "hosts", name)
		// Unattended inventory accounts for every process and loop device on a
		// dedicated runner host. The separate pilot retains its coexistence enrollment.
		onbPath := filepath.Join(r.out, "hosts", a.Host, "dir-onboard-lanes.json")
		var dedicated dircustody.OnboardingConfig
		strictDecodeJSON(filepath.Join(r.out, "hosts", a.Host, "dir-onboard.json"), &dedicated)
		dedicated.HostMode = dircustody.HostModeDedicated
		dedicated.ExistingIncusPools = nil
		writeGenerationDoc(onbPath, dedicated)

		// AllocateStorage performs local syscalls. Each installation can
		// drive only its own host and has its own durable lane journal.
		host := laneprovision.HostConfig{
			PoolScoped: r.fourRoutes, Host: a.Host, AllowedWorkflowIDs: []int64{h.workflowID}, LeaseEndpoint: "https://127.0.0.1:9444", OwnerEndpoint: "https://127.0.0.1:9443",
			LeaseServerKeySHA256: h.values["<64-HEX-CUSTODIAN-A-SPKI>"],
			OwnerKey:             h.values["<64-HEX-HOST-A-OWNER-ED25519-PUB>"], StorageKey: h.values["<64-HEX-HOST-A-STORAGE-ED25519-PUB>"],
			ExclusionPolicySHA256: h.platformPolicy, PolicyGeneration: 1, FreeFloorBytes: 1 << 30,
			OnboardingConfig: onbPath, OnboardingSHA256: dedicated.Digest(),
			Allocation: dircustody.AllocateSpec{AllocationID: a.ID, Controller: a.Controller, GroupID: a.GroupID, RepositoryID: a.RepositoryID,
				Host: a.Host, GARMPoolID: a.GARMPoolID, NativeProject: a.NativeProject, NativePool: a.NativePool,
				NativeServerKey: a.NativeServerKey, NativeScope: a.NativeScope, NativeOrigin: a.NativeOrigin, DomainID: a.DomainID,
				PolicyDigest: a.PolicyDigest, OwnerIncarnation: a.OwnerIncarnation, OwnerScopeSHA256: a.OwnerScopeSHA256,
				AllocatedBytes: a.AllocatedBytes, StorageLayout: a.StorageLayout,
				BackingDirectory: dedicated.BackingDirectory, BackingFileName: "allocation.img", SourceDirectory: filepath.Join(dir, "mount"),
				ReservationDir: filepath.Join(dir, "reservations"), LoopReservationDir: filepath.Join(dir, "loop-locks"),
				MKFSPath: "/usr/sbin/mkfs.ext4", MKFSSHA256: deterministicHex32("installed-binary", "mkfs.ext4")},
		}
		host.LeaseEndpoint, host.OwnerEndpoint = h.localURL(9444), h.localURL(9443)
		if r.fourRoutes {
			host.Allocation.BackingFileName = h.poolUUID + ".img"
			host.Allocation.LoopReservationDir = filepath.Join(r.out, "hosts", a.Host, "loop-locks")
		}
		writePrivateFile(filepath.Join(dir, "github-token"), []byte(githubToken))
		local := func(p string) string { return r.mapPath(p, "lane") }
		tls := func(ca, cert, key string) map[string]string {
			return map[string]string{"ca": local(ca), "certificate": local(cert), "key": local(key)}
		}
		lane := map[string]any{"controller": r.controller, "allowed_repositories": map[string]any{r.groupUUID: repoNumerics(r)},
			"allowed_workflows": map[string]any{r.groupUUID: flows}, "repository_ids": repoIDMap(r), "hosts": []laneprovision.HostConfig{host},
			"pause_file": filepath.Join(dir, "pause"), "drain_file": filepath.Join(dir, "drain")}
		socket := filepath.Join(dir, "birth.sock")
		platformDir := filepath.Join(dir, "platform")
		priv := func(file string) string { return filepath.Join(platformDir, file) }
		endpoint := h.localURL(9445)
		birth := map[string]any{"pool_scoped": r.fourRoutes, "enable_host_generation": false, "handoff_directory": filepath.Join(dir, "generation-handoff"), "storage_platform": h.platform, "device_registry": filepath.Join(r.out, "hosts", a.Host, "device-registry"), "device_pin_root": "/sys/fs/bpf/garm-dir", "peer_uid": 65410 + h.index, "repository_numeric_id": h.repoNumericID,
			"state_directory": filepath.Join(dir, "birth-state"), "storage": host.Allocation, "native_policy": h.policy,
			"base_certificate_file": priv("base-native.pem"), "base_key_file": priv("base-native.key"), "onboarding_config": host.OnboardingConfig, "onboarding_sha256": host.OnboardingSHA256,
			"writer": map[string]any{"public_key": h.values["<64-HEX-WRITER-ED25519-PUB>"], "endpoint": "https://127.0.0.1:9440", "server_leaf_fingerprint": h.values["<64-HEX-WRITER-SERVER-LEAF>"],
				"tls": map[string]string{"ca": priv("writer-ca.pem"), "certificate": priv("writer.pem"), "key": priv("writer.key")}},
			"fence": map[string]any{"endpoint": endpoint, "server_spki_sha256": h.values["<64-HEX-FENCE-A-SPKI>"], "tls": map[string]string{"ca": priv("fence-ca.pem"), "certificate": priv("promoter.pem"), "key": priv("promoter.key")}}}
		braw, berr := json.MarshalIndent(birth, "", "  ")
		if berr != nil {
			fatal(berr)
		}
		writePrivateFile(priv("birth.json"), append(braw, '\n'))
		doc := map[string]any{"host_birth_socket": socket, "enable_lane_provisioner": false, "commissioned_marker": filepath.Join(dir, "commissioned"),
			"lane_root": filepath.Join(dir, "lane-journal"), "max_attempts": 3, "poll_interval_seconds": 30, "lane": lane,
			"writer": map[string]any{"endpoint": "https://127.0.0.1:9440", "server_leaf_fingerprint": h.values["<64-HEX-WRITER-SERVER-LEAF>"],
				"tls": tls("/etc/garm-tier1-writer/writer-ca.pem", "/etc/garm-dir-lane/"+name+"-owner.pem", "/etc/garm-dir-lane/"+name+"-owner.key")},
			"demand_garm": map[string]any{"endpoint": "https://127.0.0.1:9430", "managed_proxy": true, "proxy_server_key_pin": r.hosts[r.hostA].values["<64-HEX-GARM-PROXY-SPKI>"], "group_id": r.groupUUID,
				"providers": []string{"disposable-guarded-dir"}, "repository_ids": ids, "tls": tls("/etc/garm-tier1-writer/garm-ca.pem", "/etc/garm-tier1-writer/garm-client.pem", "/etc/garm-tier1-writer/garm-client.key"),
				"github": map[string]any{"endpoint": githubOrigin, "authority": githubAuthority, "reference": "disposable", "token_file": filepath.Join(dir, "github-token"),
					"tls": tls("/etc/garm-dir-lane/github-ca.pem", "/etc/garm-dir-lane/github-client.pem", "/etc/garm-dir-lane/github-client.key"), "repositories": repos}}}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			fatal(err)
		}
		writePrivateFile(filepath.Join(dir, "lane-provisioner.json"), append(raw, '\n'))
		if h.index == 0 {
			writePrivateFile(filepath.Join(r.out, "lane-provisioner.json"), append(raw, '\n'))
		}
	}
	ghCA.writeCA(writerReader.GitHubCAFile)
	writePrivateFile(writerReader.GitHubTokenFile, []byte(githubToken))
	writerGitHubPath := filepath.Join(writerDir, "github-reader.json")
	writeGenerationDoc(writerGitHubPath, writerReader)
	return map[string]any{"github_config": writerGitHubPath, "repositories": writerRepos}
}

func repoNumerics(r *renderer) []any {
	out := []any{}
	for _, name := range r.order[:2] {
		out = append(out, r.hosts[name].repoNumericID)
	}
	return out
}

func repoIDMap(r *renderer) map[string]any {
	out := map[string]any{}
	for _, name := range r.order {
		h := r.hosts[name]
		out[fmt.Sprintf("%d", h.repoNumericID)] = h.repoUUID
	}
	return out
}

func (r *renderer) renderWriter(writerJobs map[string]any) {
	var merged map[string]any
	var guardedDir []any
	admitted := map[string]any{}
	for i, name := range r.order {
		h := r.hosts[name]
		raw, err := os.ReadFile(filepath.Join(r.templates, "tier1-writer-dir.json.template"))
		if err != nil {
			fatal(err)
		}
		text := r.substitute(string(raw), h.values)
		if i > 0 || r.hostA != "disposable-host-a" {
			// The shipped template is written for the first host; rewrite its
			// host-scoped names to the second host and point writer-side cert
			// files at the second host's material.
			text = strings.ReplaceAll(text, "disposable-host-a", h.allocation.Host)
			for _, base := range []string{"custody-lease", "custody-reader", "intake-reader", "intake-commissioner"} {
				text = strings.ReplaceAll(text, base+"-a.", base+"-"+h.suffix+".")
			}
		}
		if leftover := leftoverPlaceholder.FindString(text); leftover != "" {
			fatal(fmt.Errorf("writer template render for %s: unsubstituted placeholder %s", name, leftover))
		}
		var doc map[string]any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.DisallowUnknownFields()
		var extra any
		if err := dec.Decode(&doc); err != nil || dec.Decode(&extra) != io.EOF {
			fatal(fmt.Errorf("writer template render for %s: %v", name, err))
		}
		entries, ok := doc["guarded_dir"].([]any)
		if !ok || len(entries) != 1 {
			fatal(fmt.Errorf("writer template for %s must render exactly one guarded_dir entry", name))
		}
		entry := entries[0].(map[string]any)
		provider := entry["provider"].(map[string]any)
		var pools map[string]any
		if err := json.Unmarshal([]byte(h.policyPoolsJSON), &pools); err != nil {
			fatal(err)
		}
		provider["policy"].(map[string]any)["pools"] = pools
		entry["custodian_endpoint"], entry["owner_endpoint"] = h.localURL(9444), h.localURL(9443)
		guardedDir = append(guardedDir, entry)
		if rollout, ok := doc["guarded_dir_rollout"].(map[string]any); ok {
			if adm, ok := rollout["admitted_hosts"].(map[string]any); ok {
				for k, v := range adm {
					admitted[k] = v
				}
			}
		}
		if i == 0 {
			merged = doc
		}
	}
	merged["guarded_dir"] = guardedDir
	if rollout, ok := merged["guarded_dir_rollout"].(map[string]any); ok {
		rollout["admitted_hosts"] = admitted
		rollout["allowed_repository_ids"] = repoNumerics(r)
		var workflows []int64
		for _, name := range r.order[:2] {
			workflows = append(workflows, r.hosts[name].workflowID)
		}
		rollout["allowed_workflow_ids"] = workflows
	}
	remapped, err := json.MarshalIndent(r.remapValues(merged, "tier1-writer"), "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "tier1-writer-dir.json"), append(remapped, '\n'))
	var pins []string
	for i, name := range r.order {
		h := r.hosts[name]
		pins = append(pins, h.values["<64-HEX-OWNER-CLIENT-LEAF>"])
		entry := guardedDir[i].(map[string]any)
		// The merged writer reads host-specific CA roots and keeps its
		// constructive lease and read identities separate.
		suffix := h.suffix
		prefix := filepath.Join(r.out, "etc/garm-tier1-writer")
		tlsFiles := func(base, ca string) map[string]string {
			return map[string]string{
				"ca": filepath.Join(prefix, ca+"-"+suffix+".pem"), "certificate": filepath.Join(prefix, base+"-"+suffix+".pem"), "key": filepath.Join(prefix, base+"-"+suffix+".key")}
		}
		entry["owner_tls"] = tlsFiles("owner-client", "owner-client-ca")
		entry["lease_tls"] = tlsFiles("custody-lease", "custody-ca")
		entry["reader_tls"] = tlsFiles("custody-reader", "custody-ca")
		entry["create_seed_file"] = filepath.Join(prefix, "create-"+suffix+".seed")
		entry["generation_fence"].(map[string]any)["tls"] = tlsFiles("fence-reader", "fence-reader-ca")
		intake := entry["intake_authority"].(map[string]any)
		intake["tls"] = tlsFiles("intake-reader", "intake-ca")
		intake["commission_tls"] = tlsFiles("intake-commissioner", "intake-ca")
		intake["continuity_authority"].(map[string]any)["tls"] = tlsFiles("egress-reader", "egress-reader-ca")
		entry["lane_template_only"] = true
		entry["provider"].(map[string]any)["github_url"] = "https://" + githubAuthority + "/" + h.values["<OWNER>"] + "/" + h.values["<TEST-REPO-A>"]
		entry["route"].(map[string]any)["allocation"] = map[string]string{"controller": r.controller, "host": h.allocation.Host, "group_id": r.groupUUID, "repository_id": h.repoUUID, "garm_pool_id": h.poolUUID}
	}
	merged["dir_lane_provisioners"] = pins
	merged["guarded_dir_jobs"] = writerJobs
	template, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "tier1-writer-lanes.json"), append(template, '\n'))
}

// renderLaneGateway renders the stateless gateway for the two authenticated
// pool/host scopes. The readiness gate still requires writer activation.
func (r *renderer) renderLaneGateway() {
	roles := func(role string, server bool) map[string]string {
		leaf := issueLeaf(r.writerCA, "fixture-"+role, server)
		base := filepath.Join(r.out, "etc", "garm-lane-gateway", role)
		leaf.writeCert(base + ".pem")
		leaf.writeKey(base + ".key")
		return map[string]string{"ca": r.mapPath("/etc/garm-tier1-writer/writer-ca.pem", "gateway"), "certificate": base + ".pem", "key": base + ".key"}
	}
	var pools, repos []string
	var scopes []map[string]string
	policies := map[string]any{}
	for _, name := range r.order {
		h := r.hosts[name]
		pools = append(pools, h.poolUUID)
		if h.index < 2 {
			repos = append(repos, h.repoUUID)
		}
		client := issueLeaf(r.writerCA, "stock-"+name, false)
		base := filepath.Join(r.out, "etc", "garm-lane-gateway", "stock-"+name)
		client.writeCert(base + ".pem")
		client.writeKey(base + ".key")
		scopes = append(scopes, map[string]string{"controller": r.controller, "pool_id": h.poolUUID, "provider_name": "disposable-guarded-dir", "client_fingerprint": sha256Hex(client.cert.Raw)})
		var nativePools map[string]nativeapi.Pool
		if err := json.Unmarshal([]byte(h.policyPoolsJSON), &nativePools); err != nil {
			fatal(err)
		}
		policy := nativePools[h.poolUUID]
		policies[h.poolUUID] = map[string]any{"host": h.allocation.Host, "cpu_millis": 1000, "ram_mib": 1024, "flavor": policy.Flavor, "image": policy.Image, "image_fingerprint": policy.Fingerprint, "profiles": policy.ExpectedProfiles, "type": policy.Type, "arch": policy.Arch}
	}
	host := r.hosts[r.hostA]
	doc := map[string]any{
		"listen": "127.0.0.1:9441", "controller": r.controller, "server_tls": roles("gateway", true), "pools": policies, "stock_provider_scopes": scopes,
		"allocator_loop": map[string]any{"repository_ids": repos, "interval_seconds": 60, "grant_ttl_seconds": 60},
		"garm": map[string]any{"managed_proxy": true, "proxy_server_key_pin": host.values["<64-HEX-GARM-PROXY-SPKI>"], "endpoint": "https://127.0.0.1:9430",
			"providers": []string{"disposable-guarded-dir"}, "tls": map[string]string{"ca": r.mapPath("/etc/garm-tier1-writer/garm-ca.pem", "gateway"), "certificate": r.mapPath("/etc/garm-tier1-writer/garm-client.pem", "gateway"), "key": r.mapPath("/etc/garm-tier1-writer/garm-client.key", "gateway")}},
		"active_tier1_writer": map[string]any{"endpoint": "https://127.0.0.1:9440", "server_leaf_fingerprint": host.values["<64-HEX-WRITER-SERVER-LEAF>"],
			"expected_lineage_id": deterministicHex32("disposable-lineage"), "expected_qualification_id": deterministicHex32("disposable-qualification"), "expected_generation": 1,
			"gateway_tls": roles("writer-gateway", false), "allocator_tls": roles("writer-allocator", false), "guarded_dir_lane_pools": pools},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "gateway-lanes.json"), append(raw, '\n'))
}

func (r *renderer) renderWriterOperator() {
	leaf := issueLeaf(r.writerCA, "writer-operator", false)
	base := filepath.Join(r.out, "etc", "garm-tier1-writer", "operator")
	leaf.writeCert(base + ".pem")
	leaf.writeKey(base + ".key")
	operator := map[string]any{
		"endpoint":                "https://127.0.0.1:9440",
		"server_leaf_fingerprint": r.hosts[r.hostA].values["<64-HEX-WRITER-SERVER-LEAF>"],
		"tls": map[string]any{
			"ca":          r.mapPath("/etc/garm-tier1-writer/writer-ca.pem", "writer-operator"),
			"certificate": base + ".pem",
			"key":         base + ".key",
		},
	}
	raw, err := json.MarshalIndent(operator, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "tier1-writer-operator.json"), append(raw, '\n'))
}

func (r *renderer) renderManifest(onboardingPaths map[string]string) {
	hostEntry := func(name string) map[string]any {
		h := r.hosts[name]
		base := filepath.Join(r.out, "hosts", name)
		return map[string]any{
			"name":                 name,
			"repository_id":        fmt.Sprintf("%d", h.repoNumericID),
			"pool_id":              h.poolUUID,
			"acceptance_record":    filepath.Join(base, "dir-acceptance.json"),
			"owner_config":         filepath.Join(base, "dir-owner.json"),
			"custodian_config":     filepath.Join(base, "dir-custodian.json"),
			"fence_config":         filepath.Join(base, "dir-fence.json"),
			"intake_broker_config": filepath.Join(base, "dir-intake-broker.json"),
			"onboarding_config":    onboardingPaths[name],
			"exclusion_config":     filepath.Join(base, "dir-exclusion-authority.json"),
			"ssh_prefix":           []string{},
		}
	}
	digests := map[string]string{}
	for _, name := range requiredInstalledBinaries {
		digests[name] = deterministicHex32("binary-digest", name)
		if r.binDir != "" {
			digests[name] = sha256File(filepath.Join(r.binDir, name))
		}
	}
	manifest := map[string]any{
		"group_id":               r.groupUUID,
		"shared_runner_cap":      1,
		"warm_idle":              0,
		"writer_operator_config": filepath.Join(r.out, "tier1-writer-operator.json"),
		"expected_revision":      r.revision(),
		"binary_digests":         digests,
		"host_a":                 hostEntry(r.hostA),
		"host_b":                 hostEntry(r.hostB),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "manifest.json"), append(raw, '\n'))
}

// renderEgressManifestDigests pins each egress authority runtime manifest to
// the manifest bytes rendered into the fixture tree.
func (r *renderer) renderEgressManifestDigests() {
	for _, name := range r.order {
		src := filepath.Join(r.out, "hosts", name, "dir-egress-authority.json")
		var cfg map[string]any
		strictDecodeJSON(src, &cfg)
		enrollment, ok := cfg["enrollment"].(map[string]any)
		if !ok {
			fatal(fmt.Errorf("egress config for %s missing enrollment", name))
		}
		manifestPath, _ := enrollment["runtime_manifest"].(string)
		manifestRaw, err := json.Marshal(map[string]any{
			"kind":    "garm-disposable-egress-runtime-manifest",
			"host":    name,
			"version": "v1",
		})
		if err != nil {
			fatal(err)
		}
		// Stage the manifest beside the other egress fixture material; CI
		// copies the tree onto the disposable host's real /etc path.
		writePrivateFile(r.mapPath(manifestPath, "certs"), manifestRaw)
		writePrivateFile(filepath.Join(r.out, "hosts", name, "roles", "egress", "rootfs", manifestPath), manifestRaw)
		enrollment["runtime_manifest_sha256"] = sha256Hex(manifestRaw)
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			fatal(err)
		}
		writePrivateFile(src, append(raw, '\n'))
	}
}

func (r *renderer) renderIndex() {
	type entry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	var entries []entry
	err := filepath.WalkDir(r.out, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(r.out, path)
		if err != nil {
			return err
		}
		if rel == "index.json" {
			return nil
		}
		entries = append(entries, entry{Path: rel, SHA256: sha256File(path)})
		return nil
	})
	if err != nil {
		fatal(err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	raw, err := json.MarshalIndent(map[string]any{"generated_by": "renderdisposable", "files": entries}, "", "  ")
	if err != nil {
		fatal(err)
	}
	writePrivateFile(filepath.Join(r.out, "index.json"), append(raw, '\n'))
}

func main() {
	out := flag.String("out", "", "output directory for the rendered disposable example (required)")
	templates := flag.String("templates", "", "directory containing the shipped *.json.template files (required)")
	fourRoutes := flag.Bool("four-routes", false, "commission a separate pool and native original for each of two repositories on each physical host")
	hostA := flag.String("host-a", "disposable-host-a", "logical name of the first disposable host")
	hostB := flag.String("host-b", "disposable-host-b", "logical name of the second disposable host")
	controller := flag.String("controller", uuidFrom("disposable-controller"), "controller identity label")
	expectedRevision := flag.String("expected-revision", "", "reviewed 40-hex git revision for installed acceptance (default: git HEAD)")
	binDir := flag.String("bin-dir", "", "directory with the installed binaries to hash into binary_digests (default: deterministic fixture digests)")
	flag.Parse()
	if *expectedRevision != "" && !validRevision(*expectedRevision) {
		fatal(errors.New("--expected-revision must be a 40-char lowercase hex git SHA"))
	}
	if *out == "" || *templates == "" {
		fatal(errors.New("--out and --templates are required"))
	}
	if *hostA == *hostB {
		fatal(errors.New("--host-a and --host-b must differ"))
	}
	r := &renderer{fourRoutes: *fourRoutes,
		out:              *out,
		templates:        *templates,
		hostA:            *hostA,
		hostB:            *hostB,
		controller:       *controller,
		groupUUID:        uuidFrom("shared-group"),
		expectedRevision: *expectedRevision,
		binDir:           *binDir,
	}
	r.render()
	fmt.Println("rendered disposable two-host guarded-dir example at", r.out)
}
