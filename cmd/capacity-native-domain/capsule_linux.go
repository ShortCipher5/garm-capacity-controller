//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capsulepeer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// capsuleConfiguration describes inputs, never observed authority. DomainID,
// per-pool dataset and EgressDigest are derived only from actual fresh births.
// Activation requires the separate host and reviewed runtime pins plus the
// kernel-enforced boundary from this process's fresh capsule birth.
type capsuleConfiguration struct {
	Artifacts             nativezfs.ArtifactConfiguration `json:"artifacts"`
	Partition             capsulepeer.PartitionSpec       `json:"partition"`
	StorageBudgets        nativezfs.CategoryBudgets       `json:"storage_budgets"`
	HostIdentitySHA256    string                          `json:"host_identity_sha256,omitempty"`
	ExpectedZPoolGUID     string                          `json:"expected_zpool_guid,omitempty"`
	RuntimeManifest       string                          `json:"runtime_manifest,omitempty"`
	RuntimeManifestSHA256 string                          `json:"runtime_manifest_sha256,omitempty"`
	RunnerImages          map[string]string               `json:"runner_images,omitempty"`

	Control                  controlConfig               `json:"control"`
	Limits                   nativeboundary.Limits       `json:"limits"`
	Launch                   nativecapsule.Configuration `json:"launch"`
	Storage                  nativezfs.Configuration     `json:"storage"`
	Network                  nativeegress.Specification  `json:"network"`
	NetworkTools             nativeegress.Configuration  `json:"network_tools"`
	QuotaReader              nativequota.Configuration   `json:"quota_reader"`
	RuntimeQuotaHelperSHA256 string                      `json:"runtime_quota_helper_sha256"`
	DeviceRegistry           string                      `json:"device_registry"`
	DevicePinRoot            string                      `json:"device_pin_root"`
}

func loadCapsuleControl(path string) (capsuleConfiguration, error) {
	var c capsuleConfiguration
	raw, err := rootData(path, true, 4<<20)
	if err != nil {
		return c, err
	}
	if gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil {
		return c, errOwner
	}
	return c, validateCapsuleConfiguration(c)
}
func capsuleHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func validateCapsuleConfiguration(c capsuleConfiguration) error {
	if nativezfs.ValidateArtifactConfiguration(c.Artifacts) != nil || c.Partition.Validate(c.Limits) != nil || nativezfs.ValidateCategoryBudgets(c.Storage.QuotaBytes, c.StorageBudgets) != nil {
		return errOwner
	}

	if c.Control.Policy.Version != nativeapi.PartitionPolicyVersion || c.Control.Policy.DomainID != "" || c.Control.Policy.EgressDigest != "" || c.Control.Policy.LauncherSHA256 != c.Launch.StageSHA256 || c.Limits.MemoryBytes <= 0 || c.Limits.CPUMilli <= 0 || c.Limits.Tasks <= 0 || c.Storage.QuotaBytes <= 0 {
		return errOwner
	}
	// These paths are exclusively produced by the live host artifact root.
	if c.Launch.Image != "" || c.Launch.Registry != "" || c.Launch.StateParent != "" || c.Storage.Registry != "" || c.NetworkTools.Registry != "" || c.DeviceRegistry != "" ||
		c.Launch.HostIdentitySHA256 != "" ||
		c.Artifacts.ImageSHA256 != c.Launch.ImageSHA256 || c.Artifacts.Binary != c.Storage.Binary || c.Artifacts.BinarySHA256 != c.Storage.BinarySHA256 || c.Artifacts.Helper != c.Storage.Helper || c.Artifacts.HelperSHA256 != c.Storage.HelperSHA256 {
		return errOwner
	}
	if c.RuntimeQuotaHelperSHA256 != c.QuotaReader.HelperSHA256 || c.Storage.BinarySHA256 != c.QuotaReader.BinarySHA256 {
		return errOwner
	}
	endpoint, err := url.Parse(c.Control.ControllerURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" {
		return errOwner
	}
	guid, err := strconv.ParseUint(c.Storage.RootGUID, 10, 64)
	if err != nil || guid == 0 || strconv.FormatUint(guid, 10) != c.Storage.RootGUID {
		return errOwner
	}
	for _, p := range []string{c.Launch.Nspawn, c.Launch.Launcher, c.Storage.Binary, c.Storage.Helper, c.NetworkTools.IP, c.NetworkTools.NFT, c.NetworkTools.Helper, c.QuotaReader.Binary, c.QuotaReader.Helper, c.Control.PoolReader.Binary, c.Control.PoolReader.Helper, c.DevicePinRoot, c.Control.ServerCertificate, c.Control.ServerKey, c.Control.OwnerCertificate, c.Control.OwnerKey, c.Control.ControllerCA} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errOwner
		}
	}
	for _, h := range []string{c.Launch.NspawnSHA256, c.Launch.LauncherSHA256, c.Launch.ImageSHA256, c.Launch.StageSHA256, c.Storage.BinarySHA256, c.Storage.HelperSHA256, c.NetworkTools.IPSHA256, c.NetworkTools.NFTSHA256, c.NetworkTools.HelperSHA256, c.QuotaReader.BinarySHA256, c.QuotaReader.HelperSHA256, c.Control.PoolReader.BinarySHA256, c.Control.PoolReader.HelperSHA256, c.RuntimeQuotaHelperSHA256, c.Control.ControllerClientLeaf, c.Control.ControllerServerLeaf} {
		if !capsuleHash(h) {
			return errOwner
		}
	}
	host, port, e := net.SplitHostPort(c.Control.Listen)
	n, pe := strconv.Atoi(port)
	if e != nil || net.ParseIP(host) == nil || pe != nil || n < 1 || n > 65535 {
		return errOwner
	}
	network, e := nativeegress.Compile(c.Network)
	if e != nil {
		return e
	}
	// Shape checking only. This temporary policy is never returned, stored,
	// enrolled or sent to an owner. Actual identity is filled after kernel birth.
	spec := c.Control.Policy
	spec.DomainID = strings.Repeat("0", 64)
	spec.EgressDigest = network.Digest()
	spec.Pools = make(map[string]nativeapi.Pool, len(c.Control.Policy.Pools))
	storagePool, bridge := "", ""
	for id, pool := range c.Control.Policy.Pools {
		if pool.ZFSDataset != "" {
			return errOwner
		}
		if len(pool.Bridge) > 15 || pool.Bridge == "lo" || pool.Bridge == "none" || pool.Bridge == "garm0" {
			return errOwner
		}
		if storagePool != "" && storagePool != pool.StoragePool || bridge != "" && bridge != pool.Bridge {
			return errOwner
		}
		storagePool, bridge = pool.StoragePool, pool.Bridge
		pool.ZFSDataset = c.Storage.RootDataset + "/configuration-validation/pool"
		spec.Pools[id] = pool
	}
	if _, e = nativeapi.NewPolicy(spec); e != nil {
		return e
	}
	return nil
}

func isAbsoluteClean(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func validateCapsuleActivation(c capsuleConfiguration) error {
	guid, err := strconv.ParseUint(c.ExpectedZPoolGUID, 10, 64)
	artifactPool, _, _ := strings.Cut(c.Artifacts.ParentDataset, "/")
	storagePool, _, _ := strings.Cut(c.Storage.RootDataset, "/")
	if err != nil || guid == 0 || strconv.FormatUint(guid, 10) != c.ExpectedZPoolGUID || artifactPool != storagePool ||
		!capsuleHash(c.HostIdentitySHA256) || !capsuleHash(c.RuntimeManifestSHA256) ||
		!isAbsoluteClean(c.RuntimeManifest) || !isAbsoluteClean(c.Control.RetirementEnrollment) ||
		!c.Control.Policy.MatchesRunnerImages(c.RunnerImages) {
		return errConfinement
	}
	return nil
}

func distinctCapsuleRoles(leaves ...string) bool {
	seen := map[string]bool{}
	for _, leaf := range leaves {
		if !capsuleHash(leaf) || seen[leaf] {
			return false
		}
		seen[leaf] = true
	}
	return len(leaves) == 4
}

func capsuleTrust(c controlConfig) (*tls.Config, *tls.Config, error) {
	server, e := rootPair(c.ServerCertificate, c.ServerKey)
	if e != nil {
		return nil, nil, e
	}
	owner, e := rootPair(c.OwnerCertificate, c.OwnerKey)
	if e != nil {
		return nil, nil, e
	}
	if !distinctCapsuleRoles(nativeidentity.Fingerprint(server.Certificate[0]), nativeidentity.Fingerprint(owner.Certificate[0]), c.ControllerClientLeaf, c.ControllerServerLeaf) {
		return nil, nil, errOwner
	}
	ca, e := rootData(c.ControllerCA, false, 1<<20)
	if e != nil {
		return nil, nil, e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, nil, errOwner
	}
	return &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: roots, MinVersion: tls.VersionTLS13}, &tls.Config{Certificates: []tls.Certificate{owner}, RootCAs: roots, MinVersion: tls.VersionTLS13}, nil
}

// The manager records a bounded status without forwarding daemon, configuration
// or provider output to an external journal. The stage determines whether an
// operator must retain a possible partial birth before investigating.
type capsuleFailure struct {
	code   int
	reason string
}

func (f capsuleFailure) Error() string { return f.reason }

var (
	errCapsuleDisabled   = capsuleFailure{1, "guarded capsule owner disabled: explicit startup opt-in required"}
	capsuleConfigRefused = capsuleFailure{78, "capsule startup refused: verify the private configuration, enrolled host, runtime and TLS inputs"}
	capsuleHostRefused   = capsuleFailure{79, "capsule startup refused: verify the independent service, kernel facilities and enrolled ZFS pool"}
	capsuleBirthHeld     = capsuleFailure{80, "capsule birth incomplete: retain the original birth journals and inspect the original capsule"}
	capsuleSealHeld      = capsuleFailure{81, "capsule startup authority unavailable: retain the original birth and verify its confinement and startup records"}
	capsuleLiveHeld      = capsuleFailure{82, "capsule listener unavailable: pause grants and inspect the original owner boundary and held operations"}
)

func ownerExitStatus(err error) int {
	if failure, ok := err.(capsuleFailure); ok {
		return failure.code
	}
	return 1
}

// serveConfiguredCapsule owns the concrete construction order. There are no
// injected authority callbacks, imported receipts or retry/adoption paths.
// Any failure after birth leaves its permanent journals and resources intact.
func serveConfiguredCapsule(ctx context.Context, path string) (result error) {
	failure := capsuleConfigRefused
	defer func() {
		if result != nil {
			result = failure
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return errOwner
	}
	c, e := loadCapsuleControl(path)
	if e != nil {
		return e
	}
	if validateCapsuleActivation(c) != nil || nativecapsule.VerifyHostPin(c.HostIdentitySHA256) != nil {
		return errConfinement
	}
	manifest, e := nativeimage.ReadApprovedManifest(ctx, c.RuntimeManifest, c.RuntimeManifestSHA256)
	if e != nil || manifest.Files[strings.TrimPrefix(nativecapsule.NativePath, "/")].SHA256 != c.Control.Policy.NativeSHA256 ||
		manifest.Files[strings.TrimPrefix(nativecapsule.StagePath, "/")].SHA256 != c.Launch.StageSHA256 ||
		manifest.Files[strings.TrimPrefix(nativecapsule.QuotaPath, "/")].SHA256 != c.RuntimeQuotaHelperSHA256 ||
		manifest.Files[strings.TrimPrefix(nativecapsule.ZFSPath, "/")].SHA256 != c.Storage.BinarySHA256 {
		return errConfinement
	}
	for _, tool := range []string{"ip", "rsync", "setfattr", "tar", "unsquashfs", "xz", "dnsmasq", "nft", "zpool"} {
		if !manifest.HasRuntimeTool(tool) {
			return errConfinement
		}
	}
	runnerImages, e := nativeapi.OpenRunnerImages(ctx, c.Control.Policy, c.RunnerImages, c.StorageBudgets.Runtime)
	if e != nil {
		return e
	}
	defer runnerImages.Close()
	serverTLS, ownerTLS, e := capsuleTrust(c.Control)
	if e != nil {
		return e
	}
	failure = capsuleHostRefused
	if e = verifyManagerMode(true); e != nil {
		return e
	}
	if nativecapsule.PreflightLauncher(ctx, c.Launch) != nil || nativedevice.Preflight(ctx, c.DevicePinRoot) != nil {
		return errConfinement
	}
	quota, e := nativequota.New(c.QuotaReader)
	if e != nil {
		return e
	}
	pools, e := nativequota.NewPoolReader(c.Control.PoolReader)
	if e != nil {
		return e
	}
	poolName, _, _ := strings.Cut(c.Storage.RootDataset, "/")
	pool, e := pools.Read(ctx, poolName)
	if e != nil || pool.GUID() != c.ExpectedZPoolGUID {
		return errConfinement
	}
	networkPolicy, e := nativeegress.Compile(c.Network)
	if e != nil {
		return e
	}
	limits, e := nativeboundary.Observe(c.Limits)
	if e != nil {
		return e
	}
	failure = capsuleBirthHeld
	artifacts, e := nativezfs.CreateHostArtifactRoot(ctx, c.Artifacts, pools)
	if e != nil {
		return e
	}
	// Closing drops retained descriptors only, never unmounts or deletes.
	defer artifacts.Close()
	currentPool, e := artifacts.Observe(ctx)
	if e != nil || currentPool.PoolGUID() != c.ExpectedZPoolGUID || currentPool.PoolLoadGUID() != pool.LoadGUID() {
		return errConfinement
	}
	image, e := nativecapsule.PrepareRuntimeImage(ctx, artifacts)
	if e != nil {
		return e
	}
	defer image.Close()
	if e = image.VerifyInventory(ctx, c.RuntimeManifest, c.RuntimeManifestSHA256); e != nil {
		return e
	}
	paths, e := artifacts.Paths(ctx)
	if e != nil {
		return e
	}
	c.Launch.Image, c.Launch.Registry, c.Launch.StateParent = paths.Image, paths.IDs, paths.State
	c.Launch.HostIdentitySHA256 = c.HostIdentitySHA256
	c.Storage.Registry, c.NetworkTools.Registry, c.DeviceRegistry = paths.ZFS, paths.Egress, paths.Devices
	// Image copying may outlast an observation; refresh the same exact manager.
	freshLimits, e := nativeboundary.Observe(c.Limits)
	if e != nil || freshLimits.NamespaceInode() != limits.NamespaceInode() || freshLimits.RootInode() != limits.RootInode() {
		return errOwner
	}
	limits = freshLimits
	devices, e := nativedevice.Install(ctx, limits, c.DeviceRegistry, c.DevicePinRoot)
	if e != nil {
		return e
	}
	// Install on the still-empty root before the owner moves into its
	// subgroup. The read-only backing device was opened before the filter.
	if e = nativeboundary.PlaceOwner(limits); e != nil {
		return e
	}
	staged, e := nativecapsule.StartWithArtifacts(ctx, c.Launch, limits, devices, c.Partition, artifacts, image)
	if e != nil {
		return e
	}
	defer staged.Close() // descriptor close only, never kill/release/rollback
	storage, e := nativezfs.CreateFresh(ctx, staged.Peer(), c.Storage)
	if e != nil {
		return e
	}
	network, e := nativeegress.CreateFresh(ctx, staged.Peer(), networkPolicy, c.NetworkTools)
	if e != nil {
		return e
	}
	running, e := staged.Finish(ctx, storage, c.Control.Policy.NativeSHA256, c.RuntimeQuotaHelperSHA256, network)
	if e != nil {
		return e
	}
	spec := c.Control.Policy
	spec.DomainID = running.BirthID()
	spec.EgressDigest = network.Policy().Digest()
	for id, pool := range spec.Pools {
		pool.ZFSDataset = storage.Record().Dataset + "/pool"
		spec.Pools[id] = pool
	}
	policy, e := nativeapi.NewPolicy(spec)
	if e != nil {
		return e
	}
	api, e := nativeapi.NewCapsuleWithEgress(ctx, running, policy, network)
	if e != nil {
		return e
	}
	if e = running.SealStorageBudgets(ctx, c.StorageBudgets); e != nil {
		return e
	}
	if e = api.BootstrapRunnerImages(ctx, runnerImages); e != nil {
		return e
	}
	failure = capsuleSealHeld
	if e = api.SealCapsuleBoundary(ctx); e != nil {
		return e
	}
	claims, e := nativecontrol.NewClaimClient(nativecontrol.ClaimConfiguration{Endpoint: c.Control.ControllerURL, TLS: ownerTLS, ControllerServerLeaf: c.Control.ControllerServerLeaf, OwnerClientLeaf: nativeidentity.Fingerprint(ownerTLS.Certificates[0].Certificate[0]), DomainID: policy.DomainID(), PolicyDigest: policy.Digest()})
	if e != nil {
		return e
	}
	defer claims.Close()
	server, e := nativecontrol.NewCustodyGuardedExecutionServer(api, policy, claims, quota, pools, serverTLS, ownerTLS, c.Control.ControllerClientLeaf,
		retirementOwnerEnrollment(c.Control.RetirementEnrollment, ownerTLS, serverTLS))
	if e != nil {
		return e
	}
	failure = capsuleLiveHeld
	return serveCapsuleListener(ctx, c.Control.Listen, server, running)
}

func serveCapsuleListener(ctx context.Context, address string, server *http.Server, running *nativecapsule.Running) error {
	if ctx == nil || server == nil || running == nil || running.CheckStartup(ctx) != nil {
		return errOwner
	}
	listener, e := net.Listen("tcp", address)
	if e != nil {
		return errOwner
	}
	defer listener.Close()
	ended := make(chan error, 1)
	serverEnded := false
	go func() { ended <- server.ServeTLS(listener, "", "") }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
		if !serverEnded {
			<-ended
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ended:
			serverEnded = true
			return errOwner
		case <-ticker.C:
			if running.CheckStartup(ctx) != nil {
				return errOwner
			}
		}
	}
}
