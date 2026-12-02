package main

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// This operator-only configuration never comes from a browser or job payload.
// The explicit acknowledgement is not an implemented external writer fence.
type garmManagementConfiguration struct {
	StockRepository          *stockRepositoryConfig `json:"stock_repository_onboarding,omitempty"`
	PolicyCapIntervalSeconds int                    `json:"policy_cap_interval_seconds,omitempty"`
	ManagedSupervisor        bool                   `json:"managed_supervisor,omitempty"`
	ProxyServerKeyPin        string                 `json:"proxy_server_key_pin,omitempty"`
	ControllerID             string                 `json:"controller_id,omitempty"`
	// DiscoveryOnly permits provider-scoped reads with no enrolled targets or journal.
	DiscoveryOnly  bool                 `json:"discovery_only"`
	Endpoint       string               `json:"endpoint"`
	TokenFile      string               `json:"token_file"`
	TLS            securefiles.TLSFiles `json:"tls"`
	Providers      []string             `json:"providers"`
	PoolIDs        []string             `json:"pool_ids"`
	RepositoryIDs  []string             `json:"repository_ids"`
	JournalLineage string               `json:"journal_lineage"`
	Journal        string               `json:"journal"`
	// Acknowledges separate installed qualification of ALL affected demand,
	// including every pool/provider a managed repository balancer can select,
	// not only the console's pool_ids. This field does not prove that graph.
	QualifiedAdmissionRouting bool `json:"qualified_admission_routing"`
	ExclusiveSettingsWriter   bool `json:"exclusive_settings_writer"`
	// ExperimentalConditionalSettings opts the settings tuple writes
	// (priority, max_runners, min_idle_runners) on repository-scoped pools
	// into the native conditional API (If-Match + durable request receipts)
	// instead of the legacy GET/fingerprint/PUT path. All other fields and
	// scopes keep the legacy path. Off by default; construction fails closed.
	ExperimentalConditionalSettings bool `json:"experimental_conditional_settings"`
	// RepositoryPoolFence optionally names the independently qualified adapter
	// allowed to install the repository pool promotion fence. No adapter is
	// registered on this release: any present configuration is refused at
	// startup, and with the field absent promotion stays disabled with its
	// honest 409.
	RepositoryPoolFence *repositoryPoolFenceConfiguration `json:"repository_pool_fence,omitempty"`
}

func newGarmControl(config *adminConfiguration, inventoryToken, ledger string) (adminview.GarmManager, func(), error) {
	noop := func() {}
	if config == nil {
		return nil, noop, nil
	}
	if config.GarmManagement == nil {
		if config.EnableExperimentalGarmManagement {
			return nil, noop, adminview.ErrConfiguration
		}
		return nil, noop, nil
	}
	remote := config.GarmManagement
	if stockRepositoryConfiguration(config) != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	if remote.PolicyCapIntervalSeconds != 0 && !remote.ManagedSupervisor {
		return nil, noop, adminview.ErrConfiguration
	}
	if remote.ManagedSupervisor {
		client, e := managedSettingsClient(config)
		if e != nil {
			return nil, noop, e
		}
		view, e := adminview.NewManagedSettingsView(client, config.EnableExperimentalGarmManagement, remote.PoolIDs)
		if e != nil {
			client.Close()
			return nil, noop, e
		}
		return view, client.Close, nil
	}
	if remote.ProxyServerKeyPin != "" || remote.ControllerID != "" {
		return nil, noop, adminview.ErrConfiguration
	}
	if remote.DiscoveryOnly && validateGarmDiscoveryConfiguration(config) != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	if !remote.DiscoveryOnly {
		lineage, err := hex.DecodeString(remote.JournalLineage)
		if err != nil || len(lineage) != 32 || remote.JournalLineage != strings.ToLower(remote.JournalLineage) {
			return nil, noop, adminview.ErrConfiguration
		}
		if config.EnableExperimentalGarmManagement && (!config.EnableExperimentalManagement || !remote.ExclusiveSettingsWriter || !remote.QualifiedAdmissionRouting) {
			return nil, noop, adminview.ErrConfiguration
		}
		ledgerPath, err := filepath.Abs(ledger)
		if err != nil {
			return nil, noop, adminview.ErrConfiguration
		}
		journalPath, err := filepath.Abs(remote.Journal)
		if err != nil || remote.Journal == "" || journalPath == ledgerPath {
			return nil, noop, adminview.ErrConfiguration
		}

	}
	token, err := securefiles.Read(remote.TokenFile, 16384)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	token = bytes.TrimSpace(token)
	active := [][]byte{token, []byte(inventoryToken)}
	if remote.StockRepository != nil {
		for _, role := range active {
			if githubInstallationCredentialShape(bytes.TrimSpace(role)) || stockWebhookSecretShape(bytes.TrimSpace(role)) {
				return nil, noop, adminview.ErrConfiguration
			}
		}
	}
	if inventoryToken == "" || string(token) == strings.TrimSpace(inventoryToken) {
		return nil, noop, adminview.ErrConfiguration
	}
	for _, path := range []string{config.TokenFile, config.ManagementTokenFile} {
		if path == "" {
			continue
		}
		browserToken, err := securefiles.Read(path, 256)
		if err != nil || bytes.Equal(token, bytes.TrimSpace(browserToken)) {
			return nil, noop, adminview.ErrConfiguration
		}
		active = append(active, browserToken)
	}
	trust, err := securefiles.LoadTLS(remote.TLS)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	if remote.DiscoveryOnly {
		client, err := garmapi.NewPoolDiscovery(remote.Endpoint, string(token), trust, remote.Providers)
		if err != nil {
			return nil, noop, adminview.ErrConfiguration
		}
		adapter, err := adminview.NewPoolDiscoveryView(client)
		if err != nil {
			client.Close()
			return nil, noop, err
		}
		return adapter, client.Close, nil
	}
	client, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: remote.Endpoint, Token: string(token), Trust: trust, Providers: remote.Providers, PoolIDs: remote.PoolIDs, RepositoryIDs: remote.RepositoryIDs, AllowWrites: config.EnableExperimentalGarmManagement, AllowStockRepositoryEnrollment: remote.StockRepository != nil, AllowStockDisabledPoolCreation: remote.StockRepository != nil && remote.StockRepository.Pool != nil})
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	journal, err := garmmanagement.OpenJournal(remote.Journal, remote.JournalLineage)
	if err != nil {
		client.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	var conditional *garmapi.ConditionalManagementClient
	if remote.ExperimentalConditionalSettings {
		conditional, err = garmapi.NewConditionalManagement(garmapi.ManagementConfig{Endpoint: remote.Endpoint, Token: string(token), Trust: trust, Providers: remote.Providers, PoolIDs: remote.PoolIDs, RepositoryIDs: remote.RepositoryIDs, AllowWrites: config.EnableExperimentalGarmManagement, ExperimentalConditionalSettings: true})
		if err != nil {
			journal.Close()
			client.Close()
			return nil, noop, adminview.ErrConfiguration
		}
	}
	var control garmmanagement.Remote = client
	closeCatalog := noop
	if remote.StockRepository != nil {
		w, closeReader, e := stockRepositoryWriter(config, client, active)
		if e != nil {
			if conditional != nil {
				conditional.Close()
			}
			journal.Close()
			client.Close()
			return nil, noop, e
		}
		control = w
		closeCatalog = closeReader
	}
	manager, err := garmmanagement.NewConditional(control, journal, conditional)
	if err != nil {
		closeCatalog()
		if conditional != nil {
			conditional.Close()
		}
		journal.Close()
		client.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	adapter, err := adminview.NewJournalledGarm(manager, config.EnableExperimentalGarmManagement, remote.PoolIDs, remote.RepositoryIDs)
	if err != nil {
		closeCatalog()
		if conditional != nil {
			conditional.Close()
		}
		journal.Close()
		client.Close()
		return nil, noop, err
	}
	return adapter, func() {
		closeCatalog()
		if conditional != nil {
			conditional.Close()
		}
		client.Close()
		journal.Close()
	}, nil
}

// validateGarmDiscoveryConfiguration is the shared static/runtime shape
// check. It does not open or establish trust in any configured path. Runtime
// continues to authenticate using its existing protected credential loader.
func validateGarmDiscoveryConfiguration(config *adminConfiguration) error {
	if config == nil || config.GarmManagement == nil {
		return adminview.ErrConfiguration
	}
	m := config.GarmManagement
	if !m.DiscoveryOnly || m.ManagedSupervisor || config.EnableExperimentalGarmManagement ||
		m.PolicyCapIntervalSeconds != 0 || m.ProxyServerKeyPin != "" || m.ControllerID != "" ||
		len(m.PoolIDs) != 0 || len(m.RepositoryIDs) != 0 || m.Journal != "" || m.JournalLineage != "" ||
		m.QualifiedAdmissionRouting || m.ExclusiveSettingsWriter || m.ExperimentalConditionalSettings ||
		m.RepositoryPoolFence != nil {
		return adminview.ErrConfiguration
	}
	// Require only the settings runtime already needs to construct its
	// reader. Endpoint parsing, provider contents and actual file/TLS/token
	// validation remain in the existing runtime client and loaders.
	if m.Endpoint == "" || len(m.Providers) == 0 || m.TokenFile == "" ||
		m.TLS.CA == "" || m.TLS.Certificate == "" || m.TLS.Key == "" {
		return adminview.ErrConfiguration
	}
	return nil
}

// validateGarmManagementRouting rejects obvious scope/placement mismatches at
// startup. Configuration agreement is not proof of the installed Garm binary,
// provider patch or exclusivity; those still require external qualification.
func validateGarmManagementRouting(config configuration) error {
	if config.Admin != nil && config.Admin.GarmManagement != nil && config.Admin.GarmManagement.ManagedSupervisor {
		return validateManagedSettingsRouting(config)
	}

	if config.Admin == nil || !config.Admin.EnableExperimentalGarmManagement {
		return nil
	}
	management := config.Admin.GarmManagement
	if management == nil || !management.QualifiedAdmissionRouting || strings.TrimSuffix(management.Endpoint, "/") != strings.TrimSuffix(config.Garm.Endpoint, "/") {
		return adminview.ErrConfiguration
	}
	providers := map[string]bool{}
	for _, id := range config.Garm.Providers {
		providers[id] = true
	}
	for _, id := range management.Providers {
		if !providers[id] {
			return adminview.ErrConfiguration
		}
	}
	for _, id := range management.PoolIDs {
		if _, ok := config.Pools[id]; !ok {
			return adminview.ErrConfiguration
		}
	}
	return nil
}
