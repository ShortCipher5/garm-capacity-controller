package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// This operator-only configuration never comes from a browser or job payload.
// The explicit acknowledgement is not an implemented external writer fence.
type garmManagementConfiguration struct {
	PolicyCapIntervalSeconds int    `json:"policy_cap_interval_seconds,omitempty"`
	ManagedSupervisor        bool   `json:"managed_supervisor,omitempty"`
	ProxyServerKeyPin        string `json:"proxy_server_key_pin,omitempty"`
	ControllerID             string `json:"controller_id,omitempty"`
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
	QualifiedAdmissionRouting              bool                                   `json:"qualified_admission_routing"`
	ExclusiveSettingsWriter                bool                                   `json:"exclusive_settings_writer"`
	DisabledPoolStageReview                *garmmanagement.DisabledPoolStageScope `json:"disabled_pool_stage_review,omitempty"`
	RepositoryPreactivationOriginRequestID *string                                `json:"repository_preactivation_origin_request_id,omitempty"`
	OriginalRegistrationRecoveryRequestID  *string                                `json:"original_registration_recovery_request_id,omitempty"`
	// ExperimentalConditionalSettings opts the settings tuple writes
	// (priority, max_runners, min_idle_runners) on repository-scoped pools
	// into the native conditional API (If-Match + durable request receipts)
	// instead of the legacy GET/fingerprint/PUT path. All other fields and
	// scopes keep the legacy path. Off by default; construction fails closed.
	ExperimentalConditionalSettings bool `json:"experimental_conditional_settings"`
}

func newGarmControl(config *adminConfiguration, inventoryToken, ledger string, reviewSource ...*demandobserver.RepositoryIdentityReader) (adminview.GarmManager, func(), error) {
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
	if !validDisabledStageReviewConfiguration(config) || !validRepositoryPreactivationConfiguration(config) || !validOriginalRegistrationRecoveryConfiguration(config) || len(reviewSource) > 1 {
		return nil, noop, adminview.ErrConfiguration
	}
	if (remote.RepositoryPreactivationOriginRequestID != nil || remote.OriginalRegistrationRecoveryRequestID != nil) && (len(reviewSource) != 1 || reviewSource[0] == nil) {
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
	tokenFile, tlsFiles := remote.TokenFile, remote.TLS
	var tier2Writer *tier2StockSettingsWriter
	if stage := config.Tier2StockStage; stage != nil && config.EnableExperimentalGarmManagement {
		if _, ok := tier2StockStagePin(config); !ok || stage.SettingsWriter == nil {
			return nil, noop, adminview.ErrConfiguration
		}
		tier2Writer = stage.SettingsWriter
		tokenFile, tlsFiles = tier2Writer.TokenFile, tier2Writer.TLS
	}
	token, err := securefiles.Read(tokenFile, 16384)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	token = bytes.TrimSpace(token)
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
	}
	trust, err := securefiles.LoadTLS(tlsFiles)
	if err != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	if tier2Writer != nil && !stockSettingsCredentialsDistinct(config, token, trust) {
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
	client, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: remote.Endpoint, Token: string(token), Trust: trust, Providers: remote.Providers, PoolIDs: remote.PoolIDs, RepositoryIDs: remote.RepositoryIDs, AllowWrites: config.EnableExperimentalGarmManagement})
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
	manager, err := garmmanagement.NewConditional(client, journal, conditional)
	if err != nil {
		if conditional != nil {
			conditional.Close()
		}
		journal.Close()
		client.Close()
		return nil, noop, adminview.ErrConfiguration
	}
	var stageReviews []garmmanagement.DisabledPoolStageScope
	if remote.DisabledPoolStageReview != nil {
		stageReviews = append(stageReviews, *remote.DisabledPoolStageReview)
	}
	adapter, err := adminview.NewJournalledGarm(manager, config.EnableExperimentalGarmManagement, remote.PoolIDs, remote.RepositoryIDs, stageReviews...)
	if err == nil && remote.RepositoryPreactivationOriginRequestID != nil {
		err = adapter.ConfigureRepositoryPreactivation(*remote.RepositoryPreactivationOriginRequestID, reviewSource[0])
	}
	if err == nil && remote.OriginalRegistrationRecoveryRequestID != nil {
		err = adapter.ConfigureOriginalRegistrationRecovery(*remote.OriginalRegistrationRecoveryRequestID, config.RepositoryIdentityReview.GarmID, reviewSource[0])
	}
	if err != nil {
		if conditional != nil {
			conditional.Close()
		}
		journal.Close()
		client.Close()
		return nil, noop, err
	}
	return adapter, func() {
		if conditional != nil {
			conditional.Close()
		}
		client.Close()
		journal.Close()
	}, nil
}

func originalRegistrationRecoveryConfigured(a *adminConfiguration) bool {
	return a != nil && a.GarmManagement != nil && a.GarmManagement.OriginalRegistrationRecoveryRequestID != nil
}

func validOriginalRegistrationRecoveryConfiguration(a *adminConfiguration) bool {
	if !originalRegistrationRecoveryConfigured(a) {
		return true
	}
	m := a.GarmManagement
	p := a.RepositoryIdentityReview
	id := *m.OriginalRegistrationRecoveryRequestID
	if a.ManagementTokenFile == "" || p == nil || !p.Valid() || !garmmanagement.ValidOriginalRegistrationRecoveryScope(id, p.GarmID) ||
		a.EnableExperimentalGarmManagement || m.DiscoveryOnly || m.ManagedSupervisor || m.ExperimentalConditionalSettings ||
		(m.RepositoryPreactivationOriginRequestID != nil && *m.RepositoryPreactivationOriginRequestID != id) {
		return false
	}
	for _, scope := range m.RepositoryIDs {
		if scope == p.GarmID {
			return true
		}
	}
	return false
}

func validRepositoryPreactivationConfiguration(a *adminConfiguration) bool {
	if a == nil || a.GarmManagement == nil || a.GarmManagement.RepositoryPreactivationOriginRequestID == nil {
		return true
	}
	m := a.GarmManagement
	return m.DisabledPoolStageReview != nil && validDisabledStageReviewConfiguration(a) &&
		a.RepositoryIdentityReview != nil && a.RepositoryIdentityReview.Valid() &&
		a.RepositoryIdentityReview.GarmID == m.DisabledPoolStageReview.RepositoryID &&
		garmmanagement.ValidRepositoryPreactivationRequestID(*m.RepositoryPreactivationOriginRequestID, *m.DisabledPoolStageReview)
}

// The read-only route never adopts a writer/supervisor or a discovery credential.
func validDisabledStageReviewConfiguration(a *adminConfiguration) bool {
	if a == nil || a.GarmManagement == nil || a.GarmManagement.DisabledPoolStageReview == nil {
		return true
	}
	m := a.GarmManagement
	scope := m.DisabledPoolStageReview
	if !scope.Valid() || m.DiscoveryOnly || m.ManagedSupervisor || a.EnableExperimentalGarmManagement || m.ExperimentalConditionalSettings {
		return false
	}
	for _, id := range m.RepositoryIDs {
		if id == scope.RepositoryID {
			return true
		}
	}
	return false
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
		m.QualifiedAdmissionRouting || m.ExclusiveSettingsWriter || m.ExperimentalConditionalSettings {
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

// The native pool-stage writer and its dedicated readback client retain their
// security roles when the separate settings route is commissioned.
func stockSettingsCredentialsDistinct(a *adminConfiguration, token []byte, trust *tls.Config) bool {
	stage, remote := a.Tier2StockStage, a.GarmManagement
	if len(token) == 0 || tier2PinStockStageTLS(trust, stage.ServerLeafSHA256) != nil ||
		len(trust.Certificates) != 1 || trust.Certificates[0].Leaf == nil {
		return false
	}
	for _, file := range []string{remote.TokenFile, stage.WriterTokenFile, a.IncusSetup.TokenFile} {
		other, err := securefiles.Read(file, 16384)
		if err != nil || bytes.Equal(token, bytes.TrimSpace(other)) {
			return false
		}
	}
	for _, files := range []securefiles.TLSFiles{remote.TLS, stage.WriterTLS} {
		other, err := securefiles.LoadTLS(files)
		if err != nil || len(other.Certificates) != 1 || other.Certificates[0].Leaf == nil ||
			bytes.Equal(trust.Certificates[0].Leaf.RawSubjectPublicKeyInfo, other.Certificates[0].Leaf.RawSubjectPublicKeyInfo) {
			return false
		}
	}
	return true
}
