package main

import (
	"context"
	"crypto/tls"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// These transport references are distinct from enrolled backend/ledger hosts.
// No address/path/key may be supplied by a browser or a job payload.
type onboardingProfileConfiguration struct {
	TrustFromSetup     string               `json:"trust_from_setup_target,omitempty"`
	VerifiedServerName string               `json:"verified_server_name,omitempty"`
	ServerKeySHA256    string               `json:"server_key_sha256,omitempty"`
	Endpoint           string               `json:"endpoint"`
	Project            string               `json:"project"`
	StoragePool        string               `json:"storage_pool,omitempty"`
	TLS                securefiles.TLSFiles `json:"tls"`
}
type onboardingConfiguration struct {
	GuidedEnrollment bool                                      `json:"guided_host_enrollment,omitempty"`
	DormantLinkage   *adminview.GuidedDormantLinkageScope      `json:"dormant_pool_linkage,omitempty"`
	Targets          map[string]onboardingProfileConfiguration `json:"connection_targets,omitempty"`
	Profiles         map[string]onboardingProfileConfiguration `json:"profiles"`
}

func newOnboardingControl(config *adminConfiguration, store *admission.SQLiteStore) (*onboarding.Manager, func(), error) {
	noop := func() {}
	guided := config != nil && config.IncusOnboarding != nil && config.IncusOnboarding.GuidedEnrollment
	if guided && (store == nil || !config.EnableExperimentalManagement || !config.EnableExperimentalOnboardingProbes ||
		len(config.IncusOnboarding.Targets) == 0) {
		return nil, noop, adminview.ErrConfiguration
	}
	if guided {
		if err := store.InitializeGuidedOnboarding(context.Background()); err != nil {
			return nil, noop, err
		}
	}
	// Restart invalidates unconsumed discovery reviews, not already enrolled
	// capacity. Durable scope withdrawal belongs to explicitly authorized
	// guided management startup or a reviewed connector revoke/edit action.
	if store != nil {
		if err := store.InvalidateConnectionReviews(context.Background()); err != nil {
			return nil, noop, adminview.ErrConfiguration
		}
	}

	if config == nil {
		return nil, noop, nil
	}
	if config.IncusOnboarding == nil {
		if config.EnableExperimentalOnboardingProbes {
			return nil, noop, adminview.ErrConfiguration
		}
		return nil, noop, nil
	}
	if store == nil {
		return nil, noop, adminview.ErrConfiguration
	}
	profiles := config.IncusOnboarding.Profiles
	if (len(profiles) == 0 && len(config.IncusOnboarding.Targets) == 0) || len(profiles) > 32 || len(config.IncusOnboarding.Targets) > 32 {
		return nil, noop, adminview.ErrConfiguration
	}
	persisted, readErr := store.Connections(context.Background())
	if readErr != nil {
		return nil, noop, adminview.ErrConfiguration
	}
	for _, c := range persisted {
		if _, exists := profiles[c.ID]; exists {
			return nil, noop, adminview.ErrConfiguration
		}
	}
	observers := map[string]onboarding.Observer{}
	clients := []*incusapi.Client{}
	closeAll := func() {
		for _, client := range clients {
			client.Close()
		}
	}
	for id, profile := range profiles {
		if !admission.ValidOnboardingProfileID(id) || profile.Project == "" || profile.StoragePool != "" {
			closeAll()
			return nil, noop, adminview.ErrConfiguration
		}
		if profile.TrustFromSetup != "" {
			observer, e := setupProfileAnchor(config, id, profile, store)
			if e != nil {
				closeAll()
				return nil, noop, e
			}
			observers[id] = observer
			continue
		}
		client, err := onboardingProfileClient(profile)
		if err != nil {
			closeAll()
			return nil, noop, adminview.ErrConfiguration
		}
		clients = append(clients, client)
		observers[id] = client
	}
	var connections *onboarding.ConnectionService
	if len(config.IncusOnboarding.Targets) > 0 {
		targets := map[string]onboarding.ConnectionTarget{}
		for id, target := range config.IncusOnboarding.Targets {
			if !admission.ValidOnboardingProfileID(id) {
				closeAll()
				return nil, noop, adminview.ErrConfiguration
			}
			checked, err := onboardingDynamicClient(target)
			if err != nil {
				closeAll()
				return nil, noop, adminview.ErrConfiguration
			}
			checked.Close()
			pool := ""
			if guided {
				pool = target.StoragePool
			}
			targets[id] = onboarding.ConnectionTarget{Endpoint: target.Endpoint, Project: target.Project, ExpectedKey: target.ServerKeySHA256, StoragePool: pool, Factory: func(c admission.Connection) (onboarding.Observer, func(), error) {
				configured := target
				configured.ServerKeySHA256 = c.ServerKeySHA256
				// Read-only discovery may show a configured pool even when the
				// guided enrollment policy itself is not enabled.
				if c.Endpoint != configured.Endpoint || c.Project != configured.Project {
					return nil, nil, adminview.ErrConfiguration
				}
				client, err := onboardingDynamicClient(configured)
				if err != nil {
					return nil, nil, err
				}
				return client, client.Close, nil
			}}
		}
		ids := []string{}
		for id := range observers {
			ids = append(ids, id)
		}
		var err error
		connections, err = onboarding.NewConnectionService(store, targets, ids)
		if err != nil {
			closeAll()
			return nil, noop, adminview.ErrConfiguration
		}
	}
	var manager *onboarding.Manager
	var err error
	if len(observers) == 0 {
		manager, err = onboarding.NewDynamic(store, connections, config.EnableExperimentalOnboardingProbes)
	} else {
		manager, err = onboarding.New(store, observers, config.EnableExperimentalOnboardingProbes)
		if err == nil {
			manager.SetConnections(connections)
		}
	}

	if err != nil {
		closeAll()
		return nil, noop, adminview.ErrConfiguration
	}
	return manager, closeAll, nil
}

// onboardingTLS is shared with the offline config checker so runtime cannot
// bypass a malformed or rejected pin accepted by a different validation path.
func onboardingTLS(profile onboardingProfileConfiguration) (*tls.Config, error) {
	credentials, err := securefiles.LoadTLS(profile.TLS)
	if err != nil {
		return nil, err
	}
	if profile.ServerKeySHA256 != "" {
		return securefiles.WithServerKeyPin(credentials, profile.ServerKeySHA256)
	}
	return credentials, nil
}

// onboardingDynamicClient uses the deployment-owned credential alias,
// endpoint/project and optional pool. Neither approval nor a browser review
// can substitute another pool. An absent pool permits inspection only; it
// cannot supply connector enrollment headroom.
func onboardingDynamicClient(p onboardingProfileConfiguration) (*incusapi.Client, error) {
	if p.TrustFromSetup != "" || p.VerifiedServerName != "" || !admission.ValidConnectionEndpoint(p.Endpoint) {
		return nil, adminview.ErrConfiguration
	}
	creds, err := onboardingTLS(p)
	if err != nil {
		return nil, err
	}
	var client *incusapi.Client
	if p.StoragePool != "" && p.ServerKeySHA256 != "" {
		// A daemon that supplies enrollment facts must use the pinned,
		// GET-only observer transport, not just a TLS connection with a pool name.
		client, err = incusapi.NewObserver(p.Endpoint, p.Project, p.ServerKeySHA256, creds)
	} else {
		// An unapproved configuration can be locally validated, but its
		// approved runtime factory uses the durable connection's exact pin.
		client, err = incusapi.New(p.Endpoint, p.Project, creds)
	}
	if err != nil {
		return nil, err
	}
	if p.StoragePool == "" {
		return client, nil
	}
	withPool, err := client.WithStoragePool(p.StoragePool)
	if err != nil {
		client.Close()
		return nil, err
	}
	return withPool, nil
}

// onboardingProfileClient binds both Add Server's route check and subsequent
// static-profile discovery to exactly the same transport policy. An explicit
// name is never accepted from the browser or persisted dynamic connections.
func onboardingProfileClient(p onboardingProfileConfiguration) (*incusapi.Client, error) {
	if p.VerifiedServerName != "" {
		if !admission.ValidConnectionEndpoint(p.Endpoint) {
			return nil, adminview.ErrConfiguration
		}
		creds, err := securefiles.LoadTLS(p.TLS)
		if err != nil {
			return nil, err
		}
		return incusapi.NewObserverWithServerName(p.Endpoint, p.Project, p.ServerKeySHA256, p.VerifiedServerName, creds)
	}
	creds, err := onboardingTLS(p)
	if err != nil {
		return nil, err
	}
	return incusapi.New(p.Endpoint, p.Project, creds)
}
