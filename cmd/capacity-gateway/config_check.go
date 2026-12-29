package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmprotocol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	common "github.com/cloudbase/garm-provider-common/params"
)

var errStaticConfig = errors.New("static configuration check failed")

// checkStaticConfig checks only local syntax, credentials and explicit static
// constraints. It opens no database/journal/listener and makes no network call.
// It cannot establish persisted policy, reachability, fencing or readiness.
func checkStaticConfig(c configuration, provision bool) error {
	fail := func() error { return errStaticConfig }
	if validateCommissioningMode(c, provision, false) != nil {
		return fail()
	}
	if c.EnableActiveTier1Writer {
		if checkActiveTier1WriterStaticConfig(c, provision) != nil {
			return fail()
		}
		return nil
	}
	if validateActiveTier1WriterConfig(c, provision) != nil {
		return fail()
	}
	adminAddress := ""
	if c.Admin != nil {
		adminAddress = c.Admin.Listen
	}
	if validateNativeClaimConfiguration(c.NativeClaims, c.Listen, adminAddress) != nil {
		return fail()
	}
	if validateNativeRetirement(c) != nil {
		return nativecontroller.ErrConfiguration
	}
	if validateRetirement(c) != nil {
		return fail()
	}
	if validateRepositoryIdentityReviewConfig(c) != nil {
		return fail()
	}
	if validateRepositoryCatalogConfig(c.Admin) != nil {
		return fail()
	}
	if validateCIHealthConfiguration(c) != nil {
		return fail()
	}
	if validateRemoteRunnerDiskConfiguration(c) != nil {
		return fail()
	}
	if validateJobObserver(c) != nil {
		return fail()
	}
	if validateAllocatorLoop(c.AllocatorLoop) != nil {
		return fail()
	}
	if validatePolicyCapConfiguration(c) != nil {
		return fail()
	}
	allocatorSource, sourceErr := managedAllocatorSource(c)
	if sourceErr != nil {
		return fail()
	}
	if allocatorSource != nil {
		allocatorSource.Close()
	}
	advisorySource, advisoryErr := allocatorAdvisorySource(c)
	if advisoryErr != nil {
		return fail()
	}
	if advisorySource != nil {
		advisorySource.Close()
	}
	loopback := func(address string) bool {
		host, port, e := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		n, pe := strconv.Atoi(port)
		return e == nil && ip != nil && ip.IsLoopback() && pe == nil && n >= 0 && n <= 65535
	}
	if !loopback(c.Listen) || c.Controller == "" || strings.ContainsRune(c.Controller, 0) || c.Database == "" || c.IdentityFile == "" || (!c.CommissioningOnly && (len(c.Pools) == 0 || len(c.Hosts) == 0)) {
		return fail()
	}
	if validateIncusObservationMode(c, provision) != nil {
		return fail()
	}
	if provision && (c.BootstrapMode != "gateway-owned-default-cloudinit/v1" || len(c.PreparationPools) != len(c.Pools) || len(c.SourceFingerprints) == 0) {
		return fail()
	}
	seenFP := map[string]bool{}
	for _, group := range [][]string{c.ProviderFingerprints, c.SourceFingerprints} {
		for _, fp := range group {
			raw, e := hex.DecodeString(fp)
			if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != fp || seenFP[fp] {
				return fail()
			}
			seenFP[fp] = true
		}
	}
	if validateStockProviderScopes(c) != nil {
		return fail()
	}
	if _, err := nativeStockScopes(c); err != nil {
		return fail()
	}
	if !c.CommissioningOnly && len(c.ProviderFingerprints) == 0 {
		return fail()
	}
	if len(c.PreparationPools) > 0 {
		if len(c.PreparationPools) != len(c.Pools) {
			return fail()
		}
		providers := map[string]bool{}
		for _, v := range c.Garm.Providers {
			if v == "" || providers[v] {
				return fail()
			}
			providers[v] = true
		}
		allowed := map[string]bool{}
		for _, v := range c.SourceFingerprints {
			allowed[v] = true
		}
		for id, p := range c.PreparationPools {
			if _, ok := c.Pools[id]; !ok || p.Generation == nil || p.JITEnabled == nil || !providers[p.ProviderName] || len(p.SourceFingerprints) == 0 || len(p.SourceFingerprints) > 64 {
				return fail()
			}
			request := garmprotocol.PreparationRequest{Protocol: garmprotocol.PreparationVersion, Name: "source-policy-validation", PoolID: id, InstanceID: "11111111-1111-4111-8111-111111111111", Generation: *p.Generation, ProviderName: p.ProviderName, EntityType: p.EntityType, EntityID: p.EntityID, ForgeEndpointName: p.ForgeEndpointName, JITEnabled: *p.JITEnabled}
			if request.JITEnabled {
				request.AgentID = 1
			}
			if request.Validate() != nil {
				return fail()
			}
			local := map[string]bool{}
			for _, fp := range p.SourceFingerprints {
				raw, e := hex.DecodeString(fp)
				if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != fp || local[fp] || !allowed[fp] {
					return fail()
				}
				local[fp] = true
			}
		}
	}
	for id, h := range c.Hosts {
		if id == "" {
			return fail()
		}
		tls, e := securefiles.LoadTLS(h.TLS)
		if e != nil {
			return fail()
		}
		client, e := newConfiguredIncusClient(h, tls)
		if e != nil {
			return fail()
		}
		client.Close()
	}
	for id, p := range c.Pools {
		hosts := append([]string(nil), p.Hosts...)
		if p.Host != "" {
			if len(hosts) != 0 {
				return fail()
			}
			hosts = []string{p.Host}
		}
		if id == "" || len(hosts) == 0 || len(hosts) > 128 || p.Flavor == "" || p.Image == "" || (p.Arch != common.Amd64 && p.Arch != common.Arm64) || (p.Strategy != "" && p.Strategy != "first_fit" && p.Strategy != "least_runners") {
			return fail()
		}
		seen := map[string]bool{}
		for _, h := range hosts {
			if h == "" || seen[h] {
				return fail()
			}
			if _, ok := c.Hosts[h]; !ok {
				return fail()
			}
			seen[h] = true
		}
		if incusapi.ValidateSpec(incusapi.InstanceSpec{Name: "policy-validation", Type: p.Type, Profiles: p.Profiles, ImageFingerprint: p.Fingerprint, CPUMillis: p.CPU, RAMMiB: p.RAM, UserData: "validation", ControllerID: c.Controller, PoolID: id, ReservationKey: strings.Repeat("0", 64)}) != nil {
			return fail()
		}
	}
	client, token, e := inventoryClient(c, provision)
	if e != nil {
		return fail()
	}
	client.Close()
	server, e := securefiles.LoadTLS(c.ServerTLS)
	if e != nil {
		return fail()
	}
	if validateProviderProfileRole(c, server.Certificates[0]) != nil {
		return fail()
	}
	if _, e = gatewayrpc.ServerTLS(server.Certificates[0], server.RootCAs); e != nil {
		return fail()
	}
	if validateGarmManagementRouting(c) != nil {
		return fail()
	}
	if c.Admin == nil {
		return nil
	}
	a := c.Admin
	if a.OverheadRefresh != nil {
		if !a.EnableExperimentalManagement || a.OverheadRefresh.JournalDirectory == "" {
			return fail()
		}
		if _, e := loadOverheadRecipes(a.OverheadRefresh.RecipesFile); e != nil {
			return fail()
		}
	}
	if a.BrokerProfileRecipesFile != "" {
		if !a.EnableExperimentalManagement {
			return fail()
		}
		if _, e := loadBrokerProfileRecipes(a.BrokerProfileRecipesFile); e != nil {
			return fail()
		}
	}
	if !loopback(a.Listen) {
		return fail()
	}
	adminToken, e := securefiles.Read(a.TokenFile, 256)
	if e != nil {
		return fail()
	}
	adminToken = bytes.TrimSpace(adminToken)
	validToken := func(v []byte) bool {
		raw, e := hex.DecodeString(string(v))
		return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == string(v)
	}
	if !validToken(adminToken) {
		return fail()
	}
	adminTLS, e := securefiles.LoadTLS(a.TLS)
	if e == nil {
		e = a.OperatorSessions.configure(adminTLS)
	}
	if e != nil {
		return fail()
	}
	catalog, e := buildRepositoryCatalog(a, adminTLS, server)
	if e != nil {
		return fail()
	}
	if catalog != nil {
		catalog.CloseIdleConnections()
	}
	needsWrite := a.EnableExperimentalManagement || a.EnableExperimentalOnboardingProbes || originalRegistrationRecoveryConfigured(a)
	if needsWrite != (a.ManagementTokenFile != "") {
		return fail()
	}
	if needsWrite {
		write, e := securefiles.Read(a.ManagementTokenFile, 256)
		if e != nil {
			return fail()
		}
		write = bytes.TrimSpace(write)
		if !validToken(write) || bytes.Equal(write, adminToken) {
			return fail()
		}
	}
	if a.EnableIncusSetup {
		if _, _, e := loadIncusSetup(a); e != nil {
			return fail()
		}
	}
	if a.EnableRotation {
		_, _, _, token, e := loadManagedRotation(a)
		if e != nil || !validToken([]byte(token)) {
			return fail()
		}
	}
	if a.EnableNativeRegistration {
		if _, _, _, e := loadNativeRegistration(a); e != nil {
			return fail()
		}
	}
	if a.EnableNativeAssembly && (!a.EnableNativePlanning || !a.EnableNativePreparation || a.NativePreparation == nil || len(a.NativePreparation.AssemblyRecipes) < 1 || len(a.NativePreparation.AssemblyRecipes) > 8) {
		return fail()
	}
	if a.EnableNativePlanning {
		token, e := loadNativePlanning(a)
		if e != nil || !validToken([]byte(token)) {
			return fail()
		}
	}
	if a.EnableNativeAssets {
		assetTargets, _, closeAssets, e := loadNativeAssets(a)
		defer closeAssets()
		if e != nil {
			return fail()
		}
		registry, e := loadNativeAssetRegistry(a.NativeAssets)
		if e != nil {
			return fail()
		}
		if registry != nil {
			defer registry.Close()
			ids := map[string]bool{}
			for id, t := range assetTargets {
				v, e := t.Service.View(id)
				if e != nil {
					return fail()
				}
				ids[v.AssetID] = true
			}
			for _, id := range registry.AssetIDs() {
				if ids[id] {
					return fail()
				}
			}
		}
	}
	if a.EnableNativePreparation {
		_, token, closePreparation, e := loadNativePreparation(a)
		closePreparation()
		if e != nil || !validToken([]byte(token)) {
			return fail()
		}
	}
	if a.EnableFirstboot {
		_, _, token, e := loadFirstboot(a)
		if e != nil || !validToken([]byte(token)) {
			return fail()
		}
	}
	if a.EnableBootstrap {
		_, _, token, e := loadBootstrap(a)
		if e != nil || !validToken([]byte(token)) {
			return fail()
		}
	}
	if a.EnableSSHInventory {
		_, sshToken, e := newSSHInventory(a.SSHInventory, nil)
		if e != nil || !validToken([]byte(sshToken)) || bytes.Equal([]byte(sshToken), adminToken) {
			return fail()
		}
		if a.ManagementTokenFile != "" {
			write, e := securefiles.Read(a.ManagementTokenFile, 256)
			if e != nil || bytes.Equal(bytes.TrimSpace(write), []byte(sshToken)) {
				return fail()
			}
		}
	}
	if a.EnableSSHTargetManagement {
		if !a.EnableSSHInventory {
			return fail()
		}
		_, targetToken, e := newSSHTargetRegistry(a.SSHInventory, nil)
		if e != nil || !validToken([]byte(targetToken)) || bytes.Equal([]byte(targetToken), adminToken) {
			return fail()
		}
		for _, path := range []string{a.ManagementTokenFile, a.SSHInventory.TokenFile} {
			if path != "" {
				other, e := securefiles.Read(path, 256)
				if e != nil || bytes.Equal(bytes.TrimSpace(other), []byte(targetToken)) {
					return fail()
				}
			}
		}
	}
	if !validDisabledStageReviewConfiguration(a) {
		return fail()
	}
	if a.EnableExperimentalGarmManagement && (!a.EnableExperimentalManagement || a.GarmManagement == nil) {
		return fail()
	}
	if a.GarmManagement != nil && a.GarmManagement.ManagedSupervisor {
		client, e := managedSettingsClient(a)
		if e != nil {
			return fail()
		}
		client.Close()
	}
	if a.GarmManagement != nil && !a.GarmManagement.ManagedSupervisor && a.GarmManagement.DiscoveryOnly {
		// Check only the discovery configuration shape. Do not open
		// its distinct stock credential or TLS files during preflight.
		if validateGarmDiscoveryConfiguration(a) != nil {
			return fail()
		}
	}
	if a.GarmManagement != nil && !a.GarmManagement.ManagedSupervisor && !a.GarmManagement.DiscoveryOnly {
		m := a.GarmManagement
		if m.ProxyServerKeyPin != "" || m.ControllerID != "" {
			return fail()
		}
		if a.EnableExperimentalGarmManagement && (!m.ExclusiveSettingsWriter || !m.QualifiedAdmissionRouting) {
			return fail()
		}
		digest, e := hex.DecodeString(m.JournalLineage)
		if e != nil || len(digest) != 32 || hex.EncodeToString(digest) != m.JournalLineage {
			return fail()
		}
		db, e := filepath.Abs(c.Database)
		if e != nil {
			return fail()
		}
		journal, e := filepath.Abs(m.Journal)
		if e != nil || m.Journal == "" || journal == db {
			return fail()
		}
		up, e := securefiles.Read(m.TokenFile, 16384)
		if e != nil {
			return fail()
		}
		up = bytes.TrimSpace(up)
		if len(up) == 0 || bytes.Equal(up, token) || bytes.Equal(up, adminToken) {
			return fail()
		}
		if a.ManagementTokenFile != "" {
			w, e := securefiles.Read(a.ManagementTokenFile, 256)
			if e != nil || bytes.Equal(up, bytes.TrimSpace(w)) {
				return fail()
			}
		}
		trust, e := securefiles.LoadTLS(m.TLS)
		if e != nil {
			return fail()
		}
		mc, e := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: m.Endpoint, Token: string(up), Trust: trust, Providers: m.Providers, PoolIDs: m.PoolIDs, RepositoryIDs: m.RepositoryIDs, AllowWrites: a.EnableExperimentalGarmManagement})
		if e != nil {
			return fail()
		}
		mc.Close()
	}
	if a.EnableExperimentalOnboardingProbes && a.IncusOnboarding == nil {
		return fail()
	}
	if _, ok := tier2StockStagePin(a); !ok || !validNativeRepositoryScopes(a) {
		return fail()
	}
	if !validTier2RepoOriginConfig(a) {
		return fail()
	}
	if !validGuidedDormantLinkage(a) {
		return fail()
	}
	if a.IncusOnboarding != nil {
		if a.IncusOnboarding.GuidedEnrollment && (!a.EnableExperimentalManagement || !a.EnableExperimentalOnboardingProbes || len(a.IncusOnboarding.Targets) == 0) {
			return fail()
		}
		if (len(a.IncusOnboarding.Profiles) == 0 && len(a.IncusOnboarding.Targets) == 0) || len(a.IncusOnboarding.Profiles) > 32 || len(a.IncusOnboarding.Targets) > 32 {
			return fail()
		}
		for id, p := range a.IncusOnboarding.Targets {
			if !admission.ValidOnboardingProfileID(id) {
				return fail()
			}
			ic, e := onboardingDynamicClient(p)
			if e != nil {
				return fail()
			}
			ic.Close()
		}
		for id, p := range a.IncusOnboarding.Profiles {
			if !admission.ValidOnboardingProfileID(id) || p.StoragePool != "" {
				return fail()
			}
			if p.TrustFromSetup != "" {
				if _, e := setupProfileAnchor(a, id, p, nil); e != nil {
					return fail()
				}
				continue
			}
			ic, e := onboardingProfileClient(p)
			if e != nil {
				return fail()
			}
			ic.Close()
		}
	}
	return nil
}
