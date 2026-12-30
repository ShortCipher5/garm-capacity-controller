package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type writerGuardedDirProviderConfig struct {
	Policy                  nativeapi.PolicySpec `json:"policy"`
	MetadataURL             string               `json:"metadata_url"`
	GitHubURL               string               `json:"github_url"`
	RunnerArch              string               `json:"runner_arch,omitempty"`
	RepositoryNumericID     int64                `json:"repository_numeric_id,omitempty"`
	AllowedWorkflowIDs      []int64              `json:"allowed_workflow_ids,omitempty"`
	RequireBrokerCommission bool                 `json:"require_broker_commission,omitempty"`
}

type writerGuardedDirFenceConfig struct {
	Endpoint   string               `json:"endpoint"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TLS        securefiles.TLSFiles `json:"tls"`
}

type writerGuardedDirIntakeConfig struct {
	Endpoint      string                        `json:"endpoint"`
	ServerSPKI    string                        `json:"server_spki_sha256"`
	PublicKeyHex  string                        `json:"public_key_hex"`
	TLS           securefiles.TLSFiles          `json:"tls"`
	CommissionTLS *securefiles.TLSFiles         `json:"commission_tls,omitempty"`
	Continuity    *dirintake.ContinuityEndpoint `json:"continuity_authority,omitempty"`
}

type writerGuardedDirConfig struct {
	InitialCommissioning *dircommission.ReaderConfig      `json:"initial_commissioning,omitempty"`
	GenerationContinuity *dircapsule.GenerationContinuity `json:"generation_continuity,omitempty"`
	Provider             *writerGuardedDirProviderConfig  `json:"provider,omitempty"`
	Fence                *writerGuardedDirFenceConfig     `json:"generation_fence,omitempty"`
	Intake               *writerGuardedDirIntakeConfig    `json:"intake_authority,omitempty"`
	RepositoryNumericID  int64                            `json:"repository_numeric_id,omitempty"`
	LaneTemplateOnly     bool                             `json:"lane_template_only,omitempty"`
	RetainedOnly         bool                             `json:"retained_only,omitempty"`
	Route                admission.GuardedDirRoute        `json:"route"`
	Endpoint             string                           `json:"custodian_endpoint"`

	CustodianPrivateAddress string `json:"custodian_private_address,omitempty"`

	ServerSPKI    string               `json:"custodian_spki_sha256"`
	LeaseTLS      securefiles.TLSFiles `json:"lease_tls"`
	ReaderTLS     securefiles.TLSFiles `json:"reader_tls"`
	OwnerEndpoint string               `json:"owner_endpoint"`
	OwnerTLS      securefiles.TLSFiles `json:"owner_tls"`
	CreateSeed    string               `json:"create_seed_file,omitempty"`
}

// A generation-backed onboarding template is not an enrolled route. Its
// exact physical policy is unavailable until protected birth. Every attached
// and retained route still requires the measured, independently verified hash.
func (c writerGuardedDirConfig) policyPinsReady() bool {
	if c.Route.PolicyPinned() {
		return true
	}
	return c.LaneTemplateOnly && !c.RetainedOnly && c.GenerationContinuity != nil &&
		c.Intake != nil && c.Intake.Continuity != nil && c.Intake.Continuity.Pin.LeaseID == "" &&
		c.Intake.Continuity.Pin.EnforcementSHA256 == "" &&
		c.Route.Allocation.ID == "" && c.Route.Allocation.RequestKey == "" &&
		c.Route.PolicyGeneration > 0 && c.Route.ExclusionPolicySHA256 == ""
}

func installGuardedDirWriter(ctx context.Context, server *tier1writer.Server, configs []writerGuardedDirConfig, rollout *tier1writer.GuardedDirRolloutPolicy, garm writerGarmConfig, controller string, registerLanes bool, jobs *demandobserver.FleetJobSources) error {
	trust, err := securefiles.LoadTLS(garm.TLS)
	if err != nil {
		return err
	}
	var templates []tier1writer.GuardedDirWriterEnrollment
	entries := make([]tier1writer.GuardedDirWriterEnrollment, 0, len(configs))
	active, _, err := server.Store().LookupTier1Activation(ctx)
	if err != nil {
		return err
	}
	for _, config := range configs {
		a := config.Route.Allocation
		if active.Spec.IsPoolDetached(a.GARMPoolID) {
			continue
		}
		reader := jobs.Reader(a.RepositoryID)
		if jobs != nil && !config.RetainedOnly && (config.LaneTemplateOnly || a.Staged()) && !exactJobReader(reader, config) {
			return errWriterJobLifecycle
		}
		entry, err := buildGuardedDirWriterEnrollment(ctx, server.Store(), trust, config, rollout, garm, controller, reader)
		if err != nil {
			return err
		}
		if config.LaneTemplateOnly {
			if !registerLanes {
				return errConfig
			}
			templates = append(templates, entry)
		} else {
			entries = append(entries, entry)
		}
	}
	if len(entries) != 0 {
		if err := server.AttachGuardedDirWriter(ctx, entries); err != nil {
			return err
		}
	}
	for _, tpl := range templates {
		if err := server.RegisterDirLaneTemplate(tpl.Route.Allocation.Host, tpl); err != nil {
			return err
		}
	}
	return nil
}

func buildGuardedDirWriterEnrollment(ctx context.Context, store *admission.SQLiteStore, trust *tls.Config, config writerGuardedDirConfig, rollout *tier1writer.GuardedDirRolloutPolicy, garm writerGarmConfig, controller string, jobs *demandobserver.CIHealthSource) (tier1writer.GuardedDirWriterEnrollment, error) {
	var entry tier1writer.GuardedDirWriterEnrollment
	// A nil store requests static validation only. Never return a usable
	// enrollment from this path or resolve authority from site configuration.
	if !dircustody.CommissionedEndpointOK(config.Endpoint, config.CustodianPrivateAddress) {
		return entry, fmt.Errorf("%w: custodian_endpoint requires exact custodian_private_address for private custody", errConfig)
	}
	keys := map[string]bool{}
	loadRole := func(files securefiles.TLSFiles, role string) (*tls.Config, error) {
		t, err := securefiles.LoadTLS(files)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid %s TLS", errConfig, role)
		}
		key := writeranchor.CheckpointKey(t.Certificates[0].Leaf)
		if key == "" || keys[key] {
			return nil, fmt.Errorf("%w: missing or reused %s key", errConfig, role)
		}
		keys[key] = true
		return t, nil
	}
	if !config.policyPinsReady() {
		return entry, errGuardedDirPolicyPins
	}
	if !config.LaneTemplateOnly && !config.Route.ValidDeployed() {
		return entry, errConfig
	}
	leaseTrust, err := loadRole(config.LeaseTLS, "lease")
	if err != nil {
		return entry, err
	}
	readerTrust, err := loadRole(config.ReaderTLS, "reader")
	if err != nil {
		return entry, err
	}
	ownerTrust, err := loadRole(config.OwnerTLS, "owner")
	if err != nil {
		return entry, err
	}
	lease, err := dircustody.NewCommissionedClient(config.Endpoint, config.CustodianPrivateAddress, config.ServerSPKI, leaseTrust)
	if err != nil {
		return entry, err
	}
	reader, err := dircustody.NewCommissionedClient(config.Endpoint, config.CustodianPrivateAddress, config.ServerSPKI, readerTrust)
	if err != nil {
		return entry, err
	}
	var fence tier1writer.GuardedDirGenerationFence
	if config.Fence != nil {
		fenceTrust, err := loadRole(config.Fence.TLS, "fence")
		if err != nil {
			return entry, err
		}
		fenceClient, err := dirfence.NewClient(config.Fence.Endpoint, config.Fence.ServerSPKI, fenceTrust)
		if err != nil {
			return entry, err
		}
		fence = fenceClient
	}
	var intake tier1writer.GuardedDirIntakeReader
	var brokerComm dirintake.BrokerCommissioner
	var brokerPub ed25519.PublicKey
	var generationIntake *dirintake.AuthorityClient
	var continuity *dirintake.ContinuityClient
	var continuityPin dirintake.ContinuityPin
	if config.Intake != nil {
		if config.Intake.Continuity == nil {
			return entry, dirintake.ErrContinuityBroken
		}
		continuityPin = config.Intake.Continuity.Pin
		prospective := config.LaneTemplateOnly && config.GenerationContinuity != nil && continuityPin.LeaseID == "" && continuityPin.EnforcementSHA256 == ""
		if prospective && (config.RetainedOnly || config.GenerationContinuity.PublicKey != continuityPin.PublicKeyHex) {
			return entry, dirintake.ErrContinuityBroken
		}
		if !config.RetainedOnly {
			if _, err := loadRole(config.Intake.Continuity.TLS, "continuity"); err != nil {
				return entry, err
			}
			if prospective {
				continuity, err = config.Intake.Continuity.OpenProspective(config.Intake.ServerSPKI)
			} else {
				continuity, err = config.Intake.Continuity.Open(config.Intake.ServerSPKI)
			}
			if err != nil {
				return entry, err
			}
		}
		intakeTrust, err := loadRole(config.Intake.TLS, "intake")
		if err != nil {
			return entry, err
		}
		pubRaw, err := hex.DecodeString(config.Intake.PublicKeyHex)
		if err != nil || len(pubRaw) != ed25519.PublicKeySize {
			return entry, errConfig
		}
		brokerPub = ed25519.PublicKey(pubRaw)
		openIntake := func(t *tls.Config) (*dirintake.AuthorityClient, error) {
			if prospective {
				return dirintake.NewProspectiveAuthorityClient(config.Intake.Endpoint, config.Intake.ServerSPKI, t, brokerPub, continuityPin.PublicKeyHex)
			}
			return dirintake.NewAuthorityClient(config.Intake.Endpoint, config.Intake.ServerSPKI, t, brokerPub, continuityPin)
		}
		intakeClient, err := openIntake(intakeTrust)
		if err != nil {
			return entry, err
		}
		generationIntake = intakeClient
		intake = dirintake.NewCoordinator(dirintake.CoordinatorConfig{Authority: intakeClient})
		brokerComm = intakeClient
		if config.Intake.CommissionTLS != nil {
			commTrust, err := loadRole(*config.Intake.CommissionTLS, "commission")
			if err != nil {
				return entry, err
			}
			commClient, err := openIntake(commTrust)
			if err != nil {
				return entry, err
			}
			brokerComm = commClient
		}
	}
	var signer ed25519.PrivateKey
	if config.CreateSeed != "" {
		raw, err := securefiles.Read(config.CreateSeed, 65)
		if err != nil {
			return entry, err
		}
		seed, err := hex.DecodeString(string(bytes.TrimSuffix(raw, []byte("\n"))))
		clear(raw)
		if err != nil || len(seed) != ed25519.SeedSize {
			clear(seed)
			return entry, errConfig
		}
		signer = ed25519.NewKeyFromSeed(seed)
		clear(seed)
	}
	if store == nil {
		if config.Provider != nil || config.RetainedOnly && config.OwnerEndpoint != "" {
			if tier1writer.ValidateGuardedDirOwnerTransport(config.OwnerEndpoint, ownerTrust) != nil {
				return entry, fmt.Errorf("%w: owner_endpoint or owner_tls", errConfig)
			}
		}
		if p := config.Provider; p != nil {
			if config.RepositoryNumericID != 0 && p.RepositoryNumericID != 0 && config.RepositoryNumericID != p.RepositoryNumericID {
				return entry, fmt.Errorf("%w: provider repository_numeric_id", errConfig)
			}
			policy, err := nativeapi.NewGuardedDirPolicy(p.Policy)
			if err != nil {
				return entry, fmt.Errorf("%w: provider policy", errConfig)
			}
			if config.LaneTemplateOnly {
				a := config.Route.Allocation
				_, protected := policy.ProtectedImage(a.GARMPoolID)
				if !protected || policy.Host() != a.Host || policy.Controller() != a.Controller || p.RepositoryNumericID <= 0 ||
					len(p.AllowedWorkflowIDs) == 0 || len(p.AllowedWorkflowIDs) > 64 {
					return entry, fmt.Errorf("%w: lane template policy or workflow scope", errConfig)
				}
				var previous int64
				for _, id := range p.AllowedWorkflowIDs {
					if id <= previous {
						return entry, fmt.Errorf("%w: allowed_workflow_ids must be positive and strictly increasing", errConfig)
					}
					previous = id
				}
				if first := config.InitialCommissioning; first != nil {
					b := first.Scope
					if first.ValidateTransport() != nil || b.Controller != a.Controller || b.Host != a.Host || b.PoolID != a.GARMPoolID ||
						b.GroupID != a.GroupID || b.RepositoryID != a.RepositoryID || b.RepositoryNumericID != p.RepositoryNumericID ||
						b.DomainID != policy.DomainID() || b.PolicyDigest != policy.Digest() || rollout == nil ||
						rollout.AdmittedHosts[b.Host].OnboardingConfigSHA256 != b.OnboardingSHA256 {
						return entry, fmt.Errorf("%w: initial_commissioning transport or scope", errConfig)
					}
				}
			}
			client, err := stockjit.New(stockjit.Policy{ControllerID: controller, PoolID: config.Route.Allocation.GARMPoolID,
				MetadataURL: p.MetadataURL, GitHubURL: p.GitHubURL}, trust)
			if err != nil {
				return entry, fmt.Errorf("%w: metadata or GitHub URL", errConfig)
			}
			client.Close()
			source, err := managedsource.New(garm.Endpoint, garm.ProxyServerKeyPin, controller, trust)
			if err != nil {
				return entry, fmt.Errorf("%w: managed proxy", errConfig)
			}
			source.CloseIdleConnections()
		}
		return entry, nil
	}
	active, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		return entry, err
	}
	var provider *tier1writer.GuardedDirProviderEnrollment
	var originalOwner tier1writer.GuardedDirProviderOwner
	if config.RetainedOnly && config.OwnerEndpoint != "" {
		owner, ok := config.Route.ActivatedOwner(active)
		if !ok {
			return entry, errConfig
		}
		originalOwner, err = tier1writer.NewGuardedDirOwnerClient(config.OwnerEndpoint, owner.OwnerServerLeaf, ownerTrust)
		if err != nil {
			return entry, err
		}
	}
	if config.Provider != nil {
		a := config.Route.Allocation
		owner, ok := config.Route.ActivatedOwner(active)
		if config.LaneTemplateOnly {
			ok = false
			for _, scope := range active.Spec.Scopes {
				if scope.Host != a.Host || scope.GroupID != a.GroupID || scope.RepositoryID != a.RepositoryID || scope.PoolID != a.GARMPoolID ||
					!active.Spec.GuardsDirPool(a.GARMPoolID) || active.Spec.ControllerID != a.Controller {
					continue
				}
				owner, ok = active.Spec.OwnerForPool(scope.Host, scope.PoolID)
				break
			}
		}
		var authority admission.StockProviderAuthority
		if b, pending := active.Spec.PendingBirthScope(a.GARMPoolID); pending {
			c := config.InitialCommissioning
			if !config.LaneTemplateOnly || c == nil || c.Scope != b.Scope || c.ServerSPKI != b.CommissionerSPKI {
				return entry, errConfig
			}
			owner = admission.Tier1OwnerIdentityPin{Host: b.Scope.Host, DomainID: b.Scope.DomainID, PolicyDigest: b.Scope.PolicyDigest, OwnerClientLeaf: b.Scope.OwnerClientLeaf, OwnerServerLeaf: b.Scope.OwnerServerLeaf}
			ok = true
			authority = b.Authority
		}
		if !ok {
			return entry, errConfig
		}
		for _, scope := range active.Spec.Scopes {
			if scope.PoolID == a.GARMPoolID && !active.Spec.IsPoolDetached(scope.PoolID) {
				authority = scope.Authority
				break
			}
		}
		policy, err := nativeapi.NewGuardedDirPolicy(config.Provider.Policy)
		if err != nil {
			return entry, err
		}
		source := stockidentity.Configuration{Endpoint: garm.Endpoint, TLS: trust,
			Provider: authority.ProviderName, Pool: authority.PoolID, ManagedServerKeyPin: garm.ProxyServerKeyPin, ManagedControllerID: controller}
		dispatch, err := tier1writer.NewGuardedDirOwnerClient(config.OwnerEndpoint, owner.OwnerServerLeaf, ownerTrust)
		if err != nil {
			return entry, err
		}
		metadata, err := stockjit.NewManaged(ctx, stockjit.Policy{ControllerID: controller, PoolID: a.GARMPoolID,
			MetadataURL: config.Provider.MetadataURL, GitHubURL: config.Provider.GitHubURL}, source)
		if err != nil {
			return entry, err
		}

		provider = &tier1writer.GuardedDirProviderEnrollment{
			Policy:                  policy,
			Metadata:                metadata,
			Stock:                   source,
			Owner:                   dispatch,
			BrokerCommission:        brokerComm,
			BrokerPublicKey:         brokerPub,
			RequireBrokerCommission: true,
			RunnerArch:              config.Provider.RunnerArch,
			RepositoryNumericID:     config.Provider.RepositoryNumericID,
			AllowedWorkflowIDs:      config.Provider.AllowedWorkflowIDs,
		}
	}

	repoNumID := config.RepositoryNumericID
	if repoNumID == 0 && config.Provider != nil {
		repoNumID = config.Provider.RepositoryNumericID
	}
	entry = tier1writer.GuardedDirWriterEnrollment{
		GenerationIntake: generationIntake, GenerationContinuity: config.GenerationContinuity, LaneTLS: leaseTrust, LaneLeaseEndpoint: config.Endpoint, LaneReaderEndpoint: config.Endpoint, LaneLeaseServerKeySHA256: config.ServerSPKI,
		Route: config.Route, Rollout: rollout, RepositoryNumericID: repoNumID,
		Lease: lease, Reader: reader, Fence: fence, Intake: intake,
		RequireContinuity: true, RequirePolicyPins: true, ContinuityPin: continuityPin, Continuity: continuity,
		Provider: provider, RetainedOnly: config.RetainedOnly, OriginalOwner: originalOwner,
		OwnerEndpoint: config.OwnerEndpoint, OwnerTLS: ownerTrust, CreateSigner: signer,
		ObservePool: func(ctx context.Context, scope admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: garm.Endpoint, TLS: trust,
				Provider: scope.ProviderName, Pool: scope.PoolID, ManagedServerKeyPin: garm.ProxyServerKeyPin, ManagedControllerID: controller})
		},
	}
	if config.InitialCommissioning != nil {
		if !config.LaneTemplateOnly {
			return entry, errConfig
		}
		entry.ObserveInitialCommission = config.InitialCommissioning.Observe
	}
	if jobs != nil {
		entry.QueuedWorkflowDefinitionID = jobs.QueuedWorkflowDefinitionID
	}
	if config.Provider != nil {
		entry.AllowedWorkflowIDs = config.Provider.AllowedWorkflowIDs
	}
	return entry, nil
}

// Preflight and startup must agree on all repository pins, including pins
// supplied only by a protected enrollment bundle.
func checkGuardedJobCoverage(cfg writerServeConfig, sources *demandobserver.FleetJobSources) error {
	covered := map[string]bool{}
	for _, entry := range cfg.GuardedDir {
		a := entry.Route.Allocation
		if !entry.LaneTemplateOnly && !a.Staged() {
			continue
		}
		covered[a.RepositoryID] = true
	}
	// A pre-approved repository can be staged in a protected bundle instead
	// of the startup template list. It still needs an exact locator and pin.
	if len(covered) < len(cfg.GuardedDirJobs.Repositories) {
		bundles, err := loadFleetEnrollmentBundles(cfg.FleetDashboard)
		if err != nil {
			return err
		}
		for _, b := range bundles {
			if entry := b.LaneTemplate; entry != nil && entry.LaneTemplateOnly && entry.Provider != nil && entry.Route.Allocation.Controller == cfg.Controller && exactJobReader(sources.Reader(entry.Route.Allocation.RepositoryID), *entry) {
				covered[entry.Route.Allocation.RepositoryID] = true
			}
		}
	}
	if len(covered) == 0 || len(covered) != len(cfg.GuardedDirJobs.Repositories) {
		return errWriterJobLifecycle
	}
	for _, pin := range cfg.GuardedDirJobs.Repositories {
		if !covered[pin.GarmID] {
			return errWriterJobLifecycle
		}
	}
	return nil
}

func startWriterGuardedDirJobs(parent context.Context, server *tier1writer.Server, cfg writerServeConfig, sources *demandobserver.FleetJobSources) (func(), error) {
	store := server.Store()
	active, authority, err := store.LookupTier1Activation(parent)
	if err != nil || authority.Status != "active" {
		return nil, errWriterJobLifecycle
	}
	if cfg.GuardedDirJobs == nil || sources == nil {
		return nil, errWriterJobLifecycle
	}
	for _, entry := range cfg.GuardedDir {
		a := entry.Route.Allocation
		if !entry.LaneTemplateOnly && !a.Staged() {
			continue
		}
		if !active.Spec.IsPoolDetached(a.GARMPoolID) && !entry.LaneTemplateOnly {
			if _, ok := entry.Route.ActivatedOwner(active); !ok {
				return nil, errWriterJobLifecycle
			}
		}
	}
	if err := checkGuardedJobCoverage(cfg, sources); err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cursors := map[string]int64{}
		timer := time.NewTimer(0)
		defer timer.Stop()
		for i := 0; ; i++ {
			select {
			case <-life.Done():
				return
			case <-timer.C:
			}
			routes := server.GuardedDirRoutes()
			if len(routes) == 0 {
				timer.Reset(writerJobLifecycleInterval)
				continue
			}
			route := routes[i%len(routes)]
			key := route.Allocation.RequestKey
			source := sources.Reader(route.Allocation.RepositoryID)
			if source == nil {
				timer.Reset(writerJobLifecycleInterval)
				continue
			}
			cycle, stop := context.WithTimeout(life, 45*time.Second)
			cursor, _ := source.ObserveGuardedDirJobs(cycle, store, authority.Generation, route, cursors[key], writerJobLifecycleLookback)
			stop()
			cursors[key] = cursor
			timer.Reset(writerJobLifecycleInterval)
		}
	}()
	return func() { cancel(); <-done }, nil
}

// Check all configured routes, even those later found detached in activation.
func checkGuardedDirClients(ctx context.Context, cfg writerServeConfig) error {
	if len(cfg.GuardedDir) == 0 {
		return nil
	}
	if _, err := securefiles.LoadTLS(cfg.ServerTLS); err != nil {
		return fmt.Errorf("%w: writer server TLS", errConfig)
	}
	trust, err := securefiles.LoadTLS(cfg.Garm.TLS)
	if err != nil {
		return fmt.Errorf("%w: Garm TLS", errConfig)
	}
	pins := map[string]bool{}
	for _, pin := range cfg.DirLaneProvisioners {
		if !isHex32(pin) || pins[pin] {
			return fmt.Errorf("%w: dir_lane_provisioners", errConfig)
		}
		pins[pin] = true
	}
	var jobs *demandobserver.FleetJobSources
	if input := cfg.GuardedDirJobs; input != nil {
		demand, err := demandobserver.Load(input.GitHubConfig)
		if err != nil {
			return errWriterJobLifecycle
		}
		jobs, err = demandobserver.NewFleetJobSources(demand, demandobserver.CIHealthInput{Enabled: true, Repositories: input.Repositories})
		if err != nil {
			return errWriterJobLifecycle
		}
		defer jobs.Close()
	}
	templates := map[[2]string]bool{}
	for i, route := range cfg.GuardedDir {
		a := route.Route.Allocation
		if route.LaneTemplateOnly {
			key := [2]string{a.Host, a.GARMPoolID}
			if templates[key] {
				return fmt.Errorf("%w: duplicate lane template at route %d", errConfig, i)
			}
			templates[key] = true
		}
		if first := route.InitialCommissioning; first != nil {
			inventory, configured := cfg.GuardedDirInventory[a.Host]
			if !pins[first.Scope.BirthClientLeaf] || configured && inventory.HostIdentitySHA256 != first.Scope.HostIdentitySHA256 {
				return fmt.Errorf("%w: route %d birth provisioner or inventory identity", errConfig, i)
			}
		}
		reader := jobs.Reader(a.RepositoryID)
		if jobs != nil && !route.RetainedOnly && (route.LaneTemplateOnly || a.Staged()) && !exactJobReader(reader, route) {
			return fmt.Errorf("guarded route %d: %w", i, errWriterJobLifecycle)
		}
		_, err := buildGuardedDirWriterEnrollment(ctx, nil, trust, route, cfg.GuardedDirRollout, cfg.Garm, cfg.Controller, reader)
		if err != nil {
			if errors.Is(err, errConfig) {
				return fmt.Errorf("guarded route %d: %w", i, err)
			}
			return fmt.Errorf("%w: guarded route %d custody, fence, intake, continuity or signer", errConfig, i)
		}
	}
	if jobs != nil && checkGuardedJobCoverage(cfg, jobs) != nil {
		return fmt.Errorf("%w: guarded job repository coverage", errWriterJobLifecycle)
	}
	identities, servers := map[string]bool{}, map[string]bool{}
	for host, inventory := range cfg.GuardedDirInventory {
		if host != inventory.Host || !isHex32(inventory.HostIdentitySHA256) || identities[inventory.HostIdentitySHA256] || servers[inventory.ServerSPKI] {
			return fmt.Errorf("%w: ambiguous guarded inventory host or pin", errConfig)
		}
		client, err := inventory.Open()
		if err != nil {
			return fmt.Errorf("%w: guarded inventory transport", errConfig)
		}
		client.Close()
		identities[inventory.HostIdentitySHA256], servers[inventory.ServerSPKI] = true, true
	}
	return nil
}
