package main

import (
	"context"
	"crypto/tls"
	"github.com/ShortCipher5/garm-capacity-controller/internal/certhealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/firstboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostmetrics"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
	"github.com/ShortCipher5/garm-capacity-controller/internal/overheadrefresh"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type adminConfiguration struct {
	OperatorSessions            *operatorSessions                     `json:"operator_sessions,omitempty"`
	CertificateHealth           *certhealth.Reader                    `json:"certificate_health,omitempty"`
	HostObservations            *hostmetrics.FleetConfiguration       `json:"host_observations,omitempty"`
	IncusSetup                  *incusSetupConfiguration              `json:"incus_host_setup,omitempty"`
	EnableIncusSetup            bool                                  `json:"-"`
	NativeAssets                *nativeAssetsConfiguration            `json:"native_assets,omitempty"`
	EnableNativeAssets          bool                                  `json:"-"`
	RepositoryIdentityReview    *demandobserver.RepositoryIdentityPin `json:"github_repository_review,omitempty"`
	RepositoryCatalog           *repositoryCatalogConfiguration       `json:"github_repository_catalog,omitempty"`
	EnableRepositoryCatalog     bool                                  `json:"-"`
	demandObserverRuntime       *demandobserver.Service
	nativeRetirementRuntime     *nativecontroller.RetirementService
	jobObserverRuntime          *jobobserver.Service
	NativeRegistration          *nativeRegistrationConfiguration `json:"native_registration,omitempty"`
	EnableNativeRegistration    bool                             `json:"-"`
	NativeEnrollmentRecipesFile string                           `json:"native_enrollment_recipes_file,omitempty"`
	OverheadRefresh             *overheadRefreshConfiguration    `json:"owner_overhead_refresh,omitempty"`
	EnableNativeAssembly        bool                             `json:"-"`
	NativePlanning              *nativePlanningConfiguration     `json:"native_planning,omitempty"`
	EnableNativePlanning        bool                             `json:"-"`
	NativePreparation           *nativePreparationConfiguration  `json:"native_preparation,omitempty"`
	EnableNativePreparation     bool                             `json:"-"`
	BrokerProfileRecipesFile    string                           `json:"broker_profile_recipes_file,omitempty"`

	allocatorRuntime                   adminview.AllocatorStatusSource
	allocatorAdvisory                  *brokerinput.AdvisoryLoop
	Rotation                           *rotationConfiguration     `json:"inventory_key_rotation,omitempty"`
	EnableRotation                     bool                       `json:"-"`
	Firstboot                          *firstbootConfiguration    `json:"isolated_inventory_firstboot,omitempty"`
	EnableFirstboot                    bool                       `json:"-"`
	Bootstrap                          *bootstrapConfiguration    `json:"prepared_host_bootstrap,omitempty"`
	EnableBootstrap                    bool                       `json:"-"`
	SSHInventory                       *sshInventoryConfiguration `json:"ssh_inventory,omitempty"`
	EnableSSHTargetManagement          bool                       `json:"-"`
	EnableSSHInventory                 bool                       `json:"-"`
	IncusOnboarding                    *onboardingConfiguration   `json:"incus_onboarding,omitempty"`
	EnableExperimentalOnboardingProbes bool                       `json:"-"`
	onboardingRuntime                  *onboarding.Manager
	GarmManagement                     *garmManagementConfiguration         `json:"garm_management,omitempty"`
	Tier2StockStage                    *tier2StockStageConfiguration        `json:"guided_stock_pool_stage,omitempty"`
	NativeRepositoryScopes             []nativeRepositoryScopeConfiguration `json:"native_repository_scopes,omitempty"`
	nativeScopeRuntimes                []*tier2StockStageRuntime
	tier2StockStageRuntime             *tier2StockStageRuntime
	Tier2RepoOrigin                    *tier2RepoOriginConfiguration `json:"guided_repository_origin,omitempty"`
	tier2RepoOriginRuntime             *tier2RepoOriginRuntime
	EnableExperimentalGarmManagement   bool `json:"-"`
	garmRuntime                        adminview.GarmManager
	EnableExperimentalManagement       bool                 `json:"-"`
	Listen                             string               `json:"listen"`
	TLS                                securefiles.TLSFiles `json:"tls"`
	ManagementTokenFile                string               `json:"management_token_file,omitempty"`
	TokenFile                          string               `json:"token_file"`
	Assets                             string               `json:"assets"`
}

func newAdminServer(config *adminConfiguration, store *admission.SQLiteStore, provision bool) (*http.Server, func(), error) {
	return newAdminServerWithCIHealth(config, store, provision, nil)
}

func newAdminServerWithCIHealth(config *adminConfiguration, store *admission.SQLiteStore, provision bool, ciHealth *adminview.CIHealthSnapshot) (*http.Server, func(), error) {
	return newAdminServerWithSources(config, store, provision, adminStartupSources{ciHealth: ciHealth})
}

// Optional data sources are owned by a startup instance, not a shared/reused
// Admin configuration. Neither attachment creates a worker or opens a route.
type adminStartupSources struct {
	ciHealth                    *adminview.CIHealthSnapshot
	runnerDisk                  adminview.RunnerDiskHealthSource
	repositoryIdentity          *demandobserver.RepositoryIdentityReader
	repositoryCatalogGatewayTLS *tls.Config
}

func newAdminServerWithSources(config *adminConfiguration, store *admission.SQLiteStore, provision bool, sources adminStartupSources) (*http.Server, func(), error) {
	noop := func() {}
	if config == nil {
		if sources.ciHealth != nil || sources.runnerDisk != nil || sources.repositoryIdentity != nil || sources.repositoryCatalogGatewayTLS != nil {
			return nil, noop, adminview.ErrConfiguration
		}
		return nil, noop, nil
	}
	if _, ok := tier2StockStagePin(config); !ok || !validNativeRepositoryScopes(config) || !validTier2RepoOriginConfig(config) || !nativeRegistrationModeAllowed(config) || !validGuidedDormantLinkage(config) {
		return nil, noop, adminview.ErrConfiguration
	}
	host, _, err := net.SplitHostPort(config.Listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return nil, noop, adminview.ErrConfiguration
	}
	token, err := securefiles.Read(config.TokenFile, 256)
	if err != nil {
		return nil, noop, err
	}
	credentials, err := securefiles.LoadTLS(config.TLS)
	if err == nil {
		err = config.OperatorSessions.configure(credentials)
	}
	if err != nil {
		return nil, noop, err
	}
	var root *os.Root
	cleanup := noop
	if config.Assets != "" {
		root, err = os.OpenRoot(config.Assets)
		if err != nil {
			return nil, noop, adminview.ErrConfiguration
		}
		cleanup = func() { root.Close() }
	}
	handler, err := adminview.New(store, strings.TrimSpace(string(token)), root, provision)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	if err := handler.SetCertificateHealth(config.CertificateHealth); err != nil {
		cleanup()
		return nil, noop, err
	}
	catalog, err := buildRepositoryCatalog(config, credentials, sources.repositoryCatalogGatewayTLS)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	if catalog != nil {
		if err := handler.SetRepositoryCatalog(catalog, config.RepositoryCatalog.OwnerID); err != nil {
			catalog.CloseIdleConnections()
			cleanup()
			return nil, noop, err
		}
		old := cleanup
		cleanup = func() { catalog.CloseIdleConnections(); old() }
	}
	handler.SetAllocatorStatusSource(config.allocatorRuntime)
	if config.allocatorAdvisory != nil {
		handler.SetAllocatorPlanSource(config.allocatorAdvisory)
	}
	if sources.ciHealth != nil {
		if err := handler.SetCIHealthSnapshot(sources.ciHealth); err != nil {
			cleanup()
			return nil, noop, err
		}
	}
	if sources.runnerDisk != nil {
		handler.SetRunnerDiskHealthSource(sources.runnerDisk)
	}
	if sources.repositoryIdentity != nil {
		if err := handler.SetRepositoryIdentityReader(sources.repositoryIdentity); err != nil {
			cleanup()
			return nil, noop, err
		}
	}
	handler.SetDemandObserver(config.demandObserverRuntime)
	handler.SetJobObserver(config.jobObserverRuntime)
	handler.SetNativeRetirement(config.nativeRetirementRuntime)
	needsCredential := config.EnableExperimentalManagement || config.EnableExperimentalOnboardingProbes || originalRegistrationRecoveryConfigured(config)
	if needsCredential != (config.ManagementTokenFile != "") {
		cleanup()
		return nil, noop, adminview.ErrConfiguration
	}
	var managementToken string
	if needsCredential {
		writeToken, err := securefiles.Read(config.ManagementTokenFile, 256)
		if err != nil {
			cleanup()
			return nil, noop, err
		}
		managementToken = strings.TrimSpace(string(writeToken))
	}
	if config.EnableExperimentalManagement {
		if err := handler.EnableManagement(managementToken); err != nil {
			cleanup()
			return nil, noop, err
		}
	}
	if config.NativeEnrollmentRecipesFile != "" {
		recipes, e := loadNativeEnrollmentRecipes(config.NativeEnrollmentRecipesFile)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetNativeEnrollmentRecipes(recipes); e != nil {
			cleanup()
			return nil, noop, e
		}
	}
	if config.OverheadRefresh != nil {
		recipes, e := loadOverheadRecipes(config.OverheadRefresh.RecipesFile)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		service, e := overheadrefresh.NewService(context.Background(), store, config.OverheadRefresh.JournalDirectory, recipes)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetOverheadRefresh(service); e != nil {
			service.Close()
			cleanup()
			return nil, noop, e
		}
		previousCleanup := cleanup
		cleanup = func() { service.Close(); previousCleanup() }
	}
	if config.BrokerProfileRecipesFile != "" {
		recipes, e := loadBrokerProfileRecipes(config.BrokerProfileRecipesFile)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetBrokerProfileRecipes(recipes); e != nil {
			cleanup()
			return nil, noop, e
		}
	}
	if config.GarmManagement != nil {
		if config.garmRuntime == nil {
			cleanup()
			return nil, noop, adminview.ErrConfiguration
		}
		if err := handler.SetGarmManager(config.garmRuntime, config.EnableExperimentalGarmManagement); err != nil {
			cleanup()
			return nil, noop, err
		}
		if originalRegistrationRecoveryConfigured(config) {
			if err := handler.EnableOriginalRegistrationRecovery(managementToken); err != nil {
				cleanup()
				return nil, noop, err
			}
		}
	} else if config.EnableExperimentalGarmManagement {
		cleanup()
		return nil, noop, adminview.ErrConfiguration
	}
	if config.IncusOnboarding != nil {
		if config.onboardingRuntime == nil {
			cleanup()
			return nil, noop, adminview.ErrConfiguration
		}
		probeToken := ""
		if config.EnableExperimentalOnboardingProbes {
			if managementToken == "" {
				cleanup()
				return nil, noop, adminview.ErrConfiguration
			}
			probeToken = managementToken
		}
		if err := handler.SetOnboarding(config.onboardingRuntime, probeToken); err != nil {
			cleanup()
			return nil, noop, err
		}
		if config.IncusOnboarding.GuidedEnrollment {
			if err := handler.EnableGuidedOnboarding(context.Background()); err != nil {
				cleanup()
				return nil, noop, err
			}
			if config.Tier2RepoOrigin != nil {
				runtime := config.tier2RepoOriginRuntime
				if runtime == nil || handler.ConfigureReviewedTier2RepositoryOrigin(runtime.target, runtime.registrar) != nil {
					cleanup()
					return nil, noop, adminview.ErrConfiguration
				}
			}
			if len(config.nativeScopeRuntimes) != len(config.NativeRepositoryScopes) {
				cleanup()
				return nil, noop, adminview.ErrConfiguration
			}
			for i, scope := range config.NativeRepositoryScopes {
				pin, _ := tier2StockStagePin(scope.admin(config))
				runtime := config.nativeScopeRuntimes[i]
				if runtime == nil || handler.ConfigureCommissionedStockScope(runtime.target, pin, runtime.handoff, runtime.stager, runtime.checkEnrollment) != nil {
					cleanup()
					return nil, noop, adminview.ErrConfiguration
				}
			}
			if config.Tier2StockStage != nil {
				runtime := config.tier2StockStageRuntime
				pin, _ := tier2StockStagePin(config)
				if runtime == nil || (runtime.handoff != nil && handler.ConfigureStockRepositoryHandoff(runtime.target, pin, runtime.handoff, runtime.stager) != nil) ||
					handler.ConfigureReviewedTier2StockStaging(runtime.target, runtime.stager, runtime.checkEnrollment) != nil {
					cleanup()
					return nil, noop, adminview.ErrConfiguration
				}
				if stage := config.Tier2StockStage; stage.DormantGroup != nil {
					scope := tier2StockStageGroupScope(stage, pin)
					if store.InitializeTier2DormantGroupStaging(context.Background()) != nil ||
						handler.ConfigureGuidedDormantLinkageFromStage(scope, pin.Endpoint, pin.StoragePool, runtime.registrationID, runtime.stager) != nil ||
						handler.ConfigureGuidedDormantGroupFromStage(scope, pin.Endpoint, pin.StoragePool, runtime.registrationID, runtime.stager) != nil {
						cleanup()
						return nil, noop, adminview.ErrConfiguration
					}
				}
			}
			if scope := config.IncusOnboarding.DormantLinkage; scope != nil {
				target := config.IncusOnboarding.Targets[scope.CredentialRef]
				if err := handler.ConfigureGuidedDormantLinkage(*scope, target.Endpoint, target.StoragePool, *config.GarmManagement.RepositoryPreactivationOriginRequestID); err != nil {
					cleanup()
					return nil, noop, err
				}
				stock := config.GarmManagement
				stage := stock.DisabledPoolStageReview
				exact := admission.Tier2DormantGroupScope{
					Actor: scope.Actor, HostID: scope.HostID, ConnectionID: scope.ConnectionID, GroupID: scope.GroupID,
					RegistrationID: *stock.RepositoryPreactivationOriginRequestID, StageID: stage.RequestID,
					RepositoryID: stage.RepositoryID, PoolID: stage.PoolID, ProviderName: scope.Provider, ForgeEndpoint: stage.ForgeEndpoint,
					ExpectedEndpoint: target.Endpoint, ExpectedProject: scope.Project,
				}
				if store.InitializeTier2DormantGroupStaging(context.Background()) != nil ||
					handler.ConfigureGuidedDormantGroup(*scope, target.StoragePool, exact) != nil {
					cleanup()
					return nil, noop, adminview.ErrConfiguration
				}
			}
		}
	} else if config.EnableExperimentalOnboardingProbes || (config.IncusOnboarding != nil && config.IncusOnboarding.GuidedEnrollment) {
		cleanup()
		return nil, noop, adminview.ErrConfiguration
	}
	if config.EnableSSHInventory {
		service, sshToken, e := newSSHInventory(config.SSHInventory, store)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetSSHInventory(service, sshToken); e != nil {
			cleanup()
			return nil, noop, e
		}
	}
	if config.EnableSSHTargetManagement {
		if !config.EnableSSHInventory {
			cleanup()
			return nil, noop, adminview.ErrConfiguration
		}
		registry, token, e := newSSHTargetRegistry(config.SSHInventory, store)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetSSHTargetManagement(registry, token); e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = store.InitializeSSHTargets(context.Background()); e != nil {
			cleanup()
			return nil, noop, e
		}
		// Both services share the same immutable deployment policy and durable store.
		service, sshToken, e := newSSHInventory(config.SSHInventory, store)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		service.SetRegistry(registry)
		if e = handler.SetSSHInventory(service, sshToken); e != nil {
			cleanup()
			return nil, noop, e
		}
	}
	if config.EnableBootstrap {
		targets, resolve, token, e := loadBootstrap(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = store.InitializeBootstrap(context.Background()); e != nil {
			cleanup()
			return nil, noop, e
		}
		service, e := hostbootstrap.NewService(targets, store, resolve)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetBootstrap(service, token); e != nil {
			service.Close()
			cleanup()
			return nil, noop, e
		}
		oldCleanup := cleanup
		cleanup = func() { service.Close(); oldCleanup() }
	}
	if config.EnableFirstboot {
		targets, resolve, token, e := loadFirstboot(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = store.InitializeFirstboot(context.Background()); e != nil {
			cleanup()
			return nil, noop, e
		}
		service, e := firstboot.NewService(targets, store, resolve)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetFirstboot(service, token); e != nil {
			service.Close()
			cleanup()
			return nil, noop, e
		}
		oldCleanup := cleanup
		cleanup = func() { service.Close(); oldCleanup() }
	}
	if config.EnableRotation {
		targets, admin, inventory, token, e := loadManagedRotation(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		registry, _, e := newSSHTargetRegistry(config.SSHInventory, store)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = store.InitializeManagedRotation(context.Background()); e != nil {
			cleanup()
			return nil, noop, e
		}
		service, e := firstboot.NewManagedRotationService(targets, store, registry, admin, inventory)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetManagedRotation(service, token); e != nil {
			service.Close()
			cleanup()
			return nil, noop, e
		}
		old := cleanup
		cleanup = func() { service.Close(); old() }
	}
	if config.EnableNativePreparation {
		targets, token, closePreparation, e := loadNativePreparation(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetNativePreparation(targets, token); e != nil {
			closePreparation()
			cleanup()
			return nil, noop, e
		}
		old := cleanup
		cleanup = func() { closePreparation(); old() }
	}
	if config.EnableNativePlanning {
		token, e := loadNativePlanning(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.ConfigureNativePlanning(config.NativePlanning.Bindings, config.NativePlanning.SelectionDirectory, token); e != nil {
			cleanup()
			return nil, noop, e
		}
	}
	if config.EnableNativeAssembly {
		if !config.EnableNativePreparation || !config.EnableNativePlanning || config.NativePreparation == nil {
			cleanup()
			return nil, noop, adminview.ErrConfiguration
		}
		if e := handler.ConfigureNativeAssembly(config.NativePreparation.AssemblyRecipes); e != nil {
			cleanup()
			return nil, noop, e
		}
		old := cleanup
		cleanup = func() { handler.CloseNativePreparation(); old() }
	}
	if config.EnableNativeRegistration {
		planningToken, preparationToken, resolvers, e := loadNativeRegistration(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		c := config.NativeRegistration
		if e = handler.ConfigureNativeRegistration(c.Catalog, c.Directory, c.SelectionDirectory, planningToken, preparationToken, resolvers); e != nil {
			cleanup()
			return nil, noop, e
		}
		old := cleanup
		cleanup = func() { handler.CloseNativePreparation(); old() }
	}
	if config.EnableNativeAssets {
		targets, token, closeAssets, e := loadNativeAssets(config)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if e = handler.SetNativeAssets(targets, token); e != nil {
			closeAssets()
			cleanup()
			return nil, noop, e
		}
		registry, e := loadNativeAssetRegistry(config.NativeAssets)
		if e != nil {
			closeAssets()
			cleanup()
			return nil, noop, e
		}
		if registry != nil {
			if e = handler.SetNativeAssetRegistry(registry); e != nil {
				registry.Close()
				closeAssets()
				cleanup()
				return nil, noop, e
			}
		}
		old := cleanup
		cleanup = func() {
			if registry != nil {
				registry.Close()
			}
			closeAssets()
			old()
		}
	}
	if config.EnableIncusSetup {
		targets, tok, e := loadIncusSetupWithStore(config, store)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if err := store.InitializeIncusSetup(context.Background()); err != nil {
			cleanup()
			return nil, noop, err
		}
		for _, target := range targets {
			if target.Bridge != nil {
				if err := store.InitializePrerequisiteJournal(context.Background()); err != nil {
					cleanup()
					return nil, noop, err
				}
				break
			}
		}
		stop, e := handler.SetIncusSetup(targets, tok)
		if e != nil {
			cleanup()
			return nil, noop, e
		}
		if guard := buildCleanBaselineEnrollmentGuard(config, store); guard != nil {
			handler.SetHostEnrollmentGuard(guard)
		}
		old := cleanup
		cleanup = func() { stop(); old() }
	}
	handler.Audit = func(event string) { log.Print(event) }
	return &http.Server{Addr: config.Listen, Handler: config.OperatorSessions.wrap(handler), TLSConfig: credentials, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(redactedConnectionLog{}, "", 0)}, cleanup, nil
}
