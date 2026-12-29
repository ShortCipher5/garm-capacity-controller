//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedomain"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

var (
	errDirOwnerDisabled = capsuleFailure{1, "guarded dir owner disabled: explicit --allow-experimental-dir-owner opt-in required"}
	errDirOwnerConfig   = capsuleFailure{78, "guarded dir owner refused: verify private configuration, pins, and role separation"}
	errDirOwnerBoundary = capsuleFailure{79, "guarded dir owner refused: platform confinement, independent fence, or custodian unavailable"}
	errDirOwnerEgress   = capsuleFailure{79, "guarded dir owner refused: " + nativedomain.DirEgressAttachmentHold}
)

type dirOwnerIntakeConfig struct {
	Endpoint               string                  `json:"endpoint"`
	ServerSPKI             string                  `json:"server_spki_sha256"`
	PublicKeyHex           string                  `json:"public_key_hex"`
	TLS                    securefiles.TLSFiles    `json:"tls"`
	RequireLocalSettlement bool                    `json:"require_local_settlement,omitempty"`
	Continuity             dirintake.ContinuityPin `json:"continuity"`
}

type dirOwnerCapsuleConfig struct {
	Endpoint   string               `json:"endpoint"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TLS        securefiles.TLSFiles `json:"tls"`
}

type dirOwnerConfiguration struct {
	GenerationSource     *dircustody.GenerationSource        `json:"generation_source,omitempty"`
	GenerationContinuity *dircapsule.GenerationContinuity    `json:"generation_continuity,omitempty"`
	CapsuleAttachment    *dirOwnerCapsuleConfig              `json:"capsule_attachment,omitempty"`
	EnableDirOwner       bool                                `json:"enable_dir_owner"`
	DomainDir            string                              `json:"domain_dir"`
	Daemon               string                              `json:"incusd"`
	Launcher             string                              `json:"launcher"`
	RunnerImage          string                              `json:"runner_image"`
	ImageByteLimit       int64                               `json:"image_byte_limit"`
	LXCVersion           string                              `json:"lxc_version"`
	NativeServerName     string                              `json:"native_server_name"`
	Policy               nativeapi.PolicySpec                `json:"policy"`
	Allocation           nativeidentity.DirAllocation        `json:"allocation"`
	Paths                remotedisktelemetry.GuardedDirPaths `json:"paths"`
	Listen               string                              `json:"listen"`
	ServerTLS            securefiles.TLSFiles                `json:"server_tls"`
	WriterLeaf           string                              `json:"writer_leaf"`
	OwnerClientLeaf      string                              `json:"owner_client_leaf"`
	Writer               tier1writer.ClientConfig            `json:"writer"`
	WriterTLS            securefiles.TLSFiles                `json:"writer_tls"`
	WriterPublicKeyHex   string                              `json:"writer_public_key_hex"`
	StoragePublicKeyHex  string                              `json:"storage_public_key_hex"`
	OwnerReceiptSeedFile string                              `json:"owner_receipt_seed_file"`
	Keeper               writeranchor.ClientConfig           `json:"keeper"`
	KeeperTLS            securefiles.TLSFiles                `json:"keeper_tls"`
	KeeperOwnerSPKI      string                              `json:"keeper_owner_spki_sha256"`
	InitialKeeperHead    writeranchor.Head                   `json:"initial_keeper_head"`

	CustodianPrivateAddress string `json:"custodian_private_address,omitempty"`

	CustodianEndpoint   string                     `json:"custodian_endpoint"`
	CustodianServerSPKI string                     `json:"custodian_spki_sha256"`
	CustodianTLS        securefiles.TLSFiles       `json:"custodian_tls"`
	FenceEndpoint       string                     `json:"fence_endpoint"`
	FenceServerSPKI     string                     `json:"fence_spki_sha256"`
	FenceTLS            securefiles.TLSFiles       `json:"fence_tls"`
	ExclusionEndpoint   string                     `json:"exclusion_endpoint"`
	ExclusionServerSPKI string                     `json:"exclusion_spki_sha256"`
	ExclusionTLS        securefiles.TLSFiles       `json:"exclusion_tls"`
	PlatformEnforcement *dircustody.PlatformConfig `json:"platform_enforcement,omitempty"`
	ExclusionPolicySHA  string                     `json:"exclusion_policy_sha256"`
	IntakeAuthority     *dirOwnerIntakeConfig      `json:"intake_authority,omitempty"`
}

type dirOwnerPreflightReport struct {
	Status                string                                  `json:"status"`
	EnableDirOwner        bool                                    `json:"enable_dir_owner"`
	AllocationSHA256      string                                  `json:"allocation_sha256,omitempty"`
	PolicySHA256          string                                  `json:"policy_sha256,omitempty"`
	RunnerRelease         string                                  `json:"runner_release,omitempty"`
	IntakeAuthorityStatus string                                  `json:"intake_authority_status"`
	Egress                nativedomain.DirEgressPreflight         `json:"egress"`
	Platform              *dircustody.PlatformPreflightReport     `json:"platform,omitempty"`
	Headroom              *remotedisktelemetry.GuardedDirHeadroom `json:"headroom,omitempty"`
	HoldReasons           []string                                `json:"hold_reasons,omitempty"`
}

func loadDirOwnerConfig(path string) (dirOwnerConfiguration, error) {
	var c dirOwnerConfiguration
	raw, err := rootData(path, true, 1<<20)
	if err != nil {
		return c, errDirOwnerConfig
	}
	if gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil {
		return c, errDirOwnerConfig
	}
	if c.GenerationSource != nil {
		if !generationOwnerShape(c) {
			return c, errDirOwnerConfig
		}
		return c, nil
	}
	return c, validateDirOwnerConfig(c)
}

func validateDirOwnerConfig(c dirOwnerConfiguration) error {
	if !dircustody.CommissionedEndpointOK(c.CustodianEndpoint, c.CustodianPrivateAddress) {
		return errDirOwnerConfig
	}
	policy, err := nativeapi.NewGuardedDirPolicy(c.Policy)
	if err != nil {
		return errDirOwnerConfig
	}
	a := c.Allocation
	pool, found := c.Policy.Pools[a.GARMPoolID]
	if !a.Valid() || !a.Staged() || a.NativeProject != "default" || !found || pool.StoragePool != a.NativePool ||
		policy.DomainID() != a.DomainID || policy.Digest() != a.PolicyDigest ||
		policy.Host() != a.Host || policy.Controller() != a.Controller ||
		c.ImageByteLimit <= 0 || c.NativeServerName == "" || c.LXCVersion == "" {
		return errDirOwnerConfig
	}
	if c.CapsuleAttachment != nil && (a.StorageLayout != nativeidentity.DirCapsuleLayout ||
		pool.Bridge != nativeidentity.DirCapsuleBridge || c.IntakeAuthority == nil ||
		!c.IntakeAuthority.Continuity.Valid() || !c.IntakeAuthority.RequireLocalSettlement ||
		!capsuleHash(c.CapsuleAttachment.ServerSPKI)) {
		return errDirOwnerConfig
	}
	host, port, err := net.SplitHostPort(c.Listen)
	n, pErr := strconv.Atoi(port)
	ip := net.ParseIP(host)
	if err != nil || pErr != nil || ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) || n < 1 || n > 65535 {
		return errDirOwnerConfig
	}
	for _, p := range []string{c.DomainDir, c.Daemon, c.Launcher, c.RunnerImage, c.OwnerReceiptSeedFile} {
		if !isAbsoluteClean(p) || p == "/" {
			return errDirOwnerConfig
		}
	}
	for _, h := range []string{
		c.WriterLeaf, c.OwnerClientLeaf, c.WriterPublicKeyHex, c.StoragePublicKeyHex,
		c.KeeperOwnerSPKI, c.CustodianServerSPKI, c.FenceServerSPKI, c.ExclusionServerSPKI, c.ExclusionPolicySHA,
	} {
		if !capsuleHash(h) {
			return errDirOwnerConfig
		}
	}
	if c.WriterLeaf == c.OwnerClientLeaf || c.WriterPublicKeyHex == c.StoragePublicKeyHex ||
		c.InitialKeeperHead.Epoch == 0 || !capsuleHash(c.InitialKeeperHead.CheckpointSHA256) {
		return errDirOwnerConfig
	}
	return nil
}

func ownerGeneration(c dirOwnerConfiguration, e dircustody.HostGenerationEvidence) (dirOwnerConfiguration, error) {
	next := c
	a := e.Result.Allocation
	next.Allocation = a
	next.Paths = e.Result.Paths
	next.PlatformEnforcement = &e.Platform
	next.ExclusionPolicySHA = e.Result.ExclusionPolicySHA256
	next.Policy.DomainID = a.DomainID
	pin, err := next.GenerationContinuity.ForGeneration(e)
	if err != nil {
		return next, err
	}
	intake := *next.IntakeAuthority
	intake.Continuity = pin
	next.IntakeAuthority = &intake
	next.InitialKeeperHead, err = c.GenerationSource.RetirementHead(e, c.Keeper.Binding, writeranchor.RetirementRoleNative, c.InitialKeeperHead)
	if err != nil {
		return next, err
	}
	next.Keeper.Binding.Scope = a.OwnerScopeSHA256
	next.Keeper.ExpectedEpoch = next.InitialKeeperHead.Epoch
	return next, nil
}

func checkDirOwnerConfig(ctx context.Context, path string, out io.Writer) error {
	c, err := loadDirOwnerConfig(path)
	if err != nil {
		return err
	}
	if c.GenerationSource != nil {
		e, err := c.GenerationSource.Current(ctx)
		if err != nil {
			return errDirOwnerBoundary
		}
		c, err = ownerGeneration(c, e)
		if err != nil || validateDirOwnerConfig(c) != nil {
			return errDirOwnerConfig
		}
	}
	report := inspectDirOwnerPreflight(ctx, c)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func inspectDirOwnerPreflight(ctx context.Context, c dirOwnerConfiguration) dirOwnerPreflightReport {
	report := dirOwnerPreflightReport{
		Status:           "observation_only",
		EnableDirOwner:   c.EnableDirOwner,
		AllocationSHA256: c.Allocation.Digest(),
		PolicySHA256:     c.Allocation.PolicyDigest,
		Egress:           nativedomain.InspectDirEgress(),
	}
	if c.CapsuleAttachment != nil {
		report.Egress.Transport = "paused_private_capsule"
		report.Egress.NamespaceHandoff = "guardian_owned_listener"
		attachment, err := openDirOwnerAttachment(c)
		if err == nil {
			proof, err := attachment.Read(ctx, c.Allocation.Digest())
			attachment.Close()
			if err == nil && proof.EgressLive && proof.NativeSHA256 == c.Policy.NativeSHA256 && proof.StageSHA256 == c.Policy.LauncherSHA256 && proof.ExclusionPolicy == c.ExclusionPolicySHA {
				report.Egress.ExclusivePathReady = true
				report.Egress.HoldReason = ""
			}
		}
	}
	if !report.Egress.ExclusivePathReady {
		report.HoldReasons = append(report.HoldReasons, report.Egress.HoldReason)
	}
	if !c.EnableDirOwner {
		report.HoldReasons = append(report.HoldReasons, "dir_owner_disabled_in_config")
	}
	if c.CapsuleAttachment == nil && nativedomain.VerifyPinnedExecutables(ctx, c.Daemon, c.Launcher, c.Policy.NativeSHA256, c.Policy.LauncherSHA256) != nil {
		report.HoldReasons = append(report.HoldReasons, "pinned_executables_unverified")
	}
	pool := c.Policy.Pools[c.Allocation.GARMPoolID]
	if pool.ProtectedImage != nil {
		report.RunnerRelease = pool.ProtectedImage.RunnerRelease
	}
	if pool.ProtectedImage == nil || pool.ProtectedImage.RunnerRelease != protectedboot.PinnedRunnerRelease {
		report.HoldReasons = append(report.HoldReasons, "unapproved_runner_release")
	}
	policy, policyErr := nativeapi.NewGuardedDirPolicy(c.Policy)
	if imgs, err := nativeapi.OpenGuardedDirRunnerImage(ctx, policy, c.Allocation, c.RunnerImage, c.ImageByteLimit); policyErr != nil || err != nil {
		report.HoldReasons = append(report.HoldReasons, "runner_image_unverified")
	} else {
		imgs.Close()
	}
	if sample, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, c.Allocation, c.Paths); err != nil {
		report.HoldReasons = append(report.HoldReasons, "allocation_probe_unverified")
	} else {
		report.Headroom = &sample
	}
	if c.PlatformEnforcement == nil {
		report.HoldReasons = append(report.HoldReasons, "independent_storage_exclusion")
	} else {
		enrollment := dircustody.Enrollment{
			Allocation:   c.Allocation,
			Paths:        c.Paths,
			PolicySHA256: c.ExclusionPolicySHA,
			InitialHead:  c.InitialKeeperHead,
		}
		pr := dircustody.PreflightPlatform(ctx, *c.PlatformEnforcement, enrollment)
		report.Platform = &pr
		if !pr.Ready {
			report.HoldReasons = append(report.HoldReasons, "independent_storage_exclusion")
			report.HoldReasons = append(report.HoldReasons, pr.HoldReasons...)
		}
	}
	if c.IntakeAuthority == nil {
		report.IntakeAuthorityStatus = "held_upstream_stock_github_garm_contract_missing"
		report.HoldReasons = append(report.HoldReasons, "enforced_runner_intake_closure")
	} else if !c.IntakeAuthority.Continuity.Valid() {
		report.IntakeAuthorityStatus = "held_independent_egress_continuity_unconfigured"
		report.HoldReasons = append(report.HoldReasons, "independent_egress_continuity_authority_unconfigured")
	} else {
		report.IntakeAuthorityStatus = "configured_external_authority"
	}
	if len(report.HoldReasons) == 0 {
		report.Status = "ready_for_disposable_dir_owner"
	}
	return report
}

func renderDirOwnerUnit(path string, output io.Writer) error {
	c, err := loadDirOwnerConfig(path)
	if err != nil {
		return err
	}
	rendered, err := dirOwnerUnit(c, path)
	if err != nil {
		return err
	}
	_, err = io.WriteString(output, rendered)
	return err
}

func generationOwnerShape(c dirOwnerConfiguration) bool {
	return dircustody.CommissionedEndpointOK(c.CustodianEndpoint, c.CustodianPrivateAddress) &&
		c.GenerationSource != nil && c.GenerationContinuity != nil && c.IntakeAuthority != nil &&
		c.CapsuleAttachment != nil && capsuleHash(c.CapsuleAttachment.ServerSPKI) &&
		c.Allocation == (nativeidentity.DirAllocation{}) && c.Paths == (remotedisktelemetry.GuardedDirPaths{}) && c.PlatformEnforcement == nil
}

func dirOwnerUnit(c dirOwnerConfiguration, path string) (string, error) {
	if !unitPath(path) || !unitPath(c.DomainDir) {
		return "", errDirOwnerConfig
	}
	if c.GenerationSource != nil {
		if !generationOwnerShape(c) {
			return "", errDirOwnerConfig
		}
	} else if !unitPath(c.Paths.BackingDirectory) || !unitPath(c.Paths.SourceDirectory) {
		return "", errDirOwnerConfig
	}
	if c.CapsuleAttachment != nil {
		return fmt.Sprintf(`[Unit]
Description=GARM disposable guarded dir capsule owner
After=local-fs.target garm-dir-fence.service garm-dir-custodian.service garm-dir-exclusion-authority.service garm-dir-egress-authority.service garm-dir-intake-broker.service
Before=garm-tier1-writer-dir.service
StopWhenUnneeded=no

[Service]
Type=exec
User=root
Group=root
UMask=0077
ExecStart=/usr/libexec/garm-capacity/capacity-native-domain --allow-experimental-dir-owner --dir-owner-config=%s
Restart=no
NoNewPrivileges=yes
AppArmorProfile=garm-dir-capsule-owner
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH
DevicePolicy=closed
StandardOutput=journal
StandardError=journal
`, path), nil
	}
	return fmt.Sprintf(`[Unit]
Description=GARM capacity guarded-dir private native owner (experimental, default-off)
StopWhenUnneeded=no

[Service]
Type=exec
ExitType=cgroup
User=root
Group=root
UMask=0077
ExecStart=/usr/libexec/garm-capacity/capacity-native-domain --allow-experimental-dir-owner --dir-owner-config=%s
Restart=no
Delegate=yes
ProtectControlGroups=private
ProtectSystem=strict
PrivateDevices=yes
DevicePolicy=strict
DeviceAllow=/dev/null rw
InaccessiblePaths=%s
ReadWritePaths=%s %s
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETGID CAP_SETUID CAP_SETPCAP CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_AUDIT_WRITE CAP_SETFCAP
KillMode=control-group
SendSIGKILL=no
TimeoutStopSec=infinity
OOMPolicy=continue
StandardOutput=null
StandardError=null
`, path, c.Paths.BackingDirectory, filepath.Dir(c.DomainDir), c.Paths.SourceDirectory), nil
}

func decodeEd25519Hex(h string, size int) ([]byte, error) {
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != size || hex.EncodeToString(raw) != h {
		return nil, errDirOwnerConfig
	}
	return raw, nil
}

func serveConfiguredDirOwner(ctx context.Context, path string) error {
	if ctx == nil || ctx.Err() != nil {
		return errDirOwnerConfig
	}
	c, err := loadDirOwnerConfig(path)
	if err != nil {
		return err
	}
	if !c.EnableDirOwner {
		return errDirOwnerConfig
	}
	if c.GenerationSource == nil {
		return startConfiguredDirOwner(ctx, c)
	}
	return c.GenerationSource.Run(ctx, func(ctx context.Context, e dircustody.HostGenerationEvidence) error {
		next, err := ownerGeneration(c, e)
		if err != nil {
			return err
		}
		a := e.Result.Allocation
		generationDir, err := dircustody.GenerationDirectory(c.DomainDir, a.ID)
		if err != nil {
			return err
		}
		next.DomainDir = nativeCapsuleJournal(generationDir)
		if err := validateDirOwnerConfig(next); err != nil {
			return err
		}
		return startConfiguredDirOwner(ctx, next)
	})
}

// The protected generation directory exists before the original native
// journal. Only BirthGuardedDirCapsulePool may create the journal.
func nativeCapsuleJournal(generationDir string) string {
	return filepath.Join(generationDir, "native")
}

func openDirOwnerAttachment(c dirOwnerConfiguration) (*dircapsule.AttachmentClient, error) {
	if c.CapsuleAttachment == nil {
		return nil, errDirOwnerEgress
	}
	trust, err := securefiles.LoadTLS(c.CapsuleAttachment.TLS)
	if err != nil {
		return nil, err
	}
	return dircapsule.NewAttachmentClient(c.CapsuleAttachment.Endpoint, c.CapsuleAttachment.ServerSPKI, trust)
}

func confinedCapsuleOwner(backing string) bool {
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if err != nil || strings.TrimSpace(string(label)) != "garm-dir-capsule-owner (enforce)" {
		return false
	}
	noNewPrivs, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || noNewPrivs != 1 {
		return false
	}
	for _, cap := range []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_SYS_PTRACE, unix.CAP_NET_ADMIN, unix.CAP_BPF} {
		bounded, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, cap, 0, 0, 0)
		if err != nil || bounded != 0 {
			return false
		}
	}
	for _, directory := range []string{"/etc/garm-dir-egress-authority", "/var/lib/garm-dir-egress-authority", backing} {
		f, err := os.Open(directory)
		if err == nil {
			f.Close()
			return false
		}
		if !errors.Is(err, os.ErrPermission) {
			return false
		}
	}
	return true
}

func startConfiguredDirOwner(ctx context.Context, c dirOwnerConfiguration) error {
	if !c.EnableDirOwner {
		return errDirOwnerDisabled
	}
	if c.CapsuleAttachment == nil {
		return errDirOwnerEgress
	}
	if c.PlatformEnforcement == nil || !confinedCapsuleOwner(c.Paths.BackingDirectory) || managedgarm.ValidateSupervisorFilePath(c.DomainDir) != nil {
		return errDirOwnerBoundary
	}
	policy, err := nativeapi.NewGuardedDirPolicy(c.Policy)
	if err != nil {
		return errDirOwnerConfig
	}
	pool := c.Policy.Pools[c.Allocation.GARMPoolID]
	if pool.ProtectedImage == nil || pool.ProtectedImage.RunnerRelease != protectedboot.PinnedRunnerRelease {
		return errDirOwnerConfig
	}
	serverTLS, err := securefiles.LoadTLS(c.ServerTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	writerTLS, err := securefiles.LoadTLS(c.WriterTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	keeperTLS, err := securefiles.LoadTLS(c.KeeperTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	custodianTLS, err := securefiles.LoadTLS(c.CustodianTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	fenceTLS, err := securefiles.LoadTLS(c.FenceTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	exclusionTLS, err := securefiles.LoadTLS(c.ExclusionTLS)
	if err != nil {
		return errDirOwnerConfig
	}

	writerKeyRaw, err := decodeEd25519Hex(c.WriterPublicKeyHex, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	storageKeyRaw, err := decodeEd25519Hex(c.StoragePublicKeyHex, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	seedRaw, err := securefiles.Read(c.OwnerReceiptSeedFile, 65)
	if err != nil {
		return errDirOwnerConfig
	}
	defer clear(seedRaw)
	seed, err := decodeEd25519Hex(string(bytes.TrimSuffix(seedRaw, []byte("\n"))), ed25519.SeedSize)
	if err != nil {
		return err
	}
	defer clear(seed)
	ownerKey := ed25519.NewKeyFromSeed(seed)
	defer clear(ownerKey)

	writerClient, err := tier1writer.NewClient(c.Writer, writerTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	defer writerClient.Close()
	keeper, err := writeranchor.NewRetirementClient(c.Keeper, keeperTLS, writeranchor.RetirementEnrollment{
		Binding: c.Keeper.Binding, OwnerSPKISHA256: c.KeeperOwnerSPKI, OwnerGeneration: c.Allocation.OwnerIncarnation,
	})
	if err != nil {
		return errDirOwnerConfig
	}
	custodyClient, err := dircustody.NewCommissionedClient(c.CustodianEndpoint, c.CustodianPrivateAddress, c.CustodianServerSPKI, custodianTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	fenceClient, err := dirfence.NewClient(c.FenceEndpoint, c.FenceServerSPKI, fenceTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	defer fenceClient.Close()
	exclusionClient, err := dircustody.NewExclusionClient(c.ExclusionEndpoint, c.ExclusionServerSPKI, exclusionTLS)
	if err != nil {
		return errDirOwnerConfig
	}
	defer exclusionClient.Close()
	owner := tier1writer.GuardedDirNativeOwnerConfig{
		Allocation:          c.Allocation,
		Paths:               c.Paths,
		Writer:              writerClient,
		Keeper:              keeper,
		Head:                c.InitialKeeperHead,
		WriterKey:           ed25519.PublicKey(writerKeyRaw),
		StorageKey:          ed25519.PublicKey(storageKeyRaw),
		OwnerKey:            ownerKey,
		CurrentGeneration:   fenceClient,
		Custody:             custodyClient,
		RetirementExclusion: exclusionClient.RequestRetirement,
	}
	server := tier1writer.GuardedDirOwnerServerConfig{
		TLS:              serverTLS,
		WriterLeaf:       c.WriterLeaf,
		OwnerClientLeaf:  c.OwnerClientLeaf,
		NativeServerName: c.NativeServerName,
	}
	listen := func() (net.Listener, error) {
		ln, err := net.Listen("tcp", c.Listen)
		if err != nil {
			return nil, errors.New("guarded dir owner listener failed")
		}
		return ln, nil
	}
	exit, err := nativeapi.ReadRetainedCapsuleExit(c.DomainDir, c.Allocation, ownerKey.Public().(ed25519.PublicKey))
	if err == nil {
		ln, err := listen()
		if err != nil {
			return err
		}
		defer ln.Close()
		server.Listener = ln
		return tier1writer.ServeRetiredCapsuleOwner(ctx, exit, owner, server)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read exact capsule exit journal: %w", err)
	}
	images, err := nativeapi.OpenGuardedDirRunnerImage(ctx, policy, c.Allocation, c.RunnerImage, c.ImageByteLimit)
	if err != nil {
		return errDirOwnerConfig
	}
	defer images.Close()

	// Intake coordinator: when no commissioned external intake authority is
	// configured, Coordinator fails closed with ErrUpstreamIntakeContractMissing
	// so destructive STOP/DELETE stay held.
	var intakeCoord *dirintake.Coordinator
	if c.IntakeAuthority != nil {
		intakeTLS, err := securefiles.LoadTLS(c.IntakeAuthority.TLS)
		if err != nil {
			return errDirOwnerConfig
		}
		intakePub, err := decodeEd25519Hex(c.IntakeAuthority.PublicKeyHex, ed25519.PublicKeySize)
		if err != nil {
			return errDirOwnerConfig
		}
		intakeClient, err := dirintake.NewAuthorityClient(c.IntakeAuthority.Endpoint, c.IntakeAuthority.ServerSPKI, intakeTLS, ed25519.PublicKey(intakePub), c.IntakeAuthority.Continuity)
		if err != nil {
			return errDirOwnerConfig
		}
		defer intakeClient.Close()
		intakeCoord = dirintake.NewCoordinator(dirintake.CoordinatorConfig{
			Authority:              intakeClient,
			Paths:                  c.Paths,
			RequireLocalSettlement: c.IntakeAuthority.RequireLocalSettlement,
		})
	} else {
		intakeCoord = dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: nil})
	}

	attachmentClient, err := openDirOwnerAttachment(c)
	if err != nil {
		return errDirOwnerEgress
	}
	defer attachmentClient.Close()
	readAttachment := func(ctx context.Context) (nativeapi.DirCapsuleAttachment, error) {
		return attachmentClient.Read(ctx, c.Allocation.Digest())
	}
	proof, err := readAttachment(ctx)
	if err != nil || !proof.EgressLive {
		return errDirOwnerEgress
	}
	policySHA, err := dircustody.ComputePlatformPolicySHA256(*c.PlatformEnforcement, c.Allocation, c.Paths)
	if err != nil || policySHA != c.ExclusionPolicySHA || proof.ExclusionPolicy != policySHA {
		return errDirOwnerBoundary
	}
	verifyStorage := func(ctx context.Context) error {
		if !remotedisktelemetry.VerifyGuardedDirSource(ctx, c.Allocation, c.Paths) {
			return errDirOwnerBoundary
		}
		return nil
	}
	verifyCurrent := func(ctx context.Context) error { return fenceClient.VerifyCurrent(ctx, c.Allocation) }
	var birth nativeapi.FreshGuardedDirPool
	err = fenceClient.WithCurrent(ctx, c.Allocation, func(ctx context.Context) error {
		var err error
		birth, err = nativeapi.BirthGuardedDirCapsulePool(ctx, nativeapi.DirCapsuleBirth{
			Allocation: c.Allocation, StorageSource: c.Paths.SourceDirectory, LXCVersion: c.LXCVersion,
			CgroupPath: c.PlatformEnforcement.DaemonDevicePin.CgroupPath, Journal: c.DomainDir,
			Attachment: proof, Observe: readAttachment, VerifyStorage: verifyStorage, VerifyCurrent: verifyCurrent,
		}, policy)
		return err
	})
	if err != nil {
		return fmt.Errorf("create exact capsule pool: %w", err)
	}
	defer birth.Close()

	ln, err := listen()
	if err != nil {
		return err
	}
	defer ln.Close()
	server.Listener = ln
	owner.Lease = exclusionClient.RequestLease
	owner.Intake = intakeCoord
	owner.StockRegistration = attachmentClient.Register
	return tier1writer.ServeFreshGuardedDirOwner(ctx, birth, policy, images, owner, server)
}
