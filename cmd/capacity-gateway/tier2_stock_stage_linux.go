//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Configuring this separate lane commissions exactly one stock disabled-pool
// staging capability for an already acknowledged repository. It cannot grant
// general management writes, provider creation, repository adoption, or placement.
type tier2StockDormantGroupConfig struct {
	ConnectionID string `json:"connection_id"`
	GroupID      string `json:"group_id"`
	Actor        string `json:"management_actor"`
}

type tier2StockSettingsWriter struct {
	TokenFile string               `json:"token_file"`
	TLS       securefiles.TLSFiles `json:"tls"`
}

type tier2StockStageConfiguration struct {
	PoolRecipeID     string                                    `json:"pool_recipe_id,omitempty"`
	TargetID         string                                    `json:"target_id"`
	HostID           string                                    `json:"host_id"`
	CredentialRef    string                                    `json:"credential_ref"`
	OriginRequestID  string                                    `json:"origin_request_id"`
	RepositoryID     string                                    `json:"repository_id"`
	ForgeEndpoint    string                                    `json:"forge_endpoint"`
	Spec             garmapi.DisabledPoolSpec                  `json:"spec"`
	WriterTokenFile  string                                    `json:"writer_token_file"`
	WriterTLS        securefiles.TLSFiles                      `json:"writer_tls"`
	ServerLeafSHA256 string                                    `json:"server_leaf_sha256"`
	DormantGroup     *tier2StockDormantGroupConfig             `json:"dormant_group,omitempty"`
	ManualHandoff    *garmmanagement.StockRepositoryHandoffPin `json:"manual_repository_handoff,omitempty"`
	SettingsWriter   *tier2StockSettingsWriter                 `json:"settings_writer,omitempty"`
}

func tier2StockStagePin(a *adminConfiguration) (admission.Tier2StockStageTargetPin, bool) {
	var empty admission.Tier2StockStageTargetPin
	if a == nil || a.Tier2StockStage == nil {
		return empty, true
	}
	c := a.Tier2StockStage
	r := a.GarmManagement
	o := a.IncusOnboarding
	if !a.EnableExperimentalManagement || a.ManagementTokenFile == "" || !a.EnableIncusSetup ||
		!a.EnableExperimentalOnboardingProbes || o == nil || !o.GuidedEnrollment || a.IncusSetup == nil ||
		r == nil || r.DiscoveryOnly || r.ManagedSupervisor || r.ExperimentalConditionalSettings ||
		r.Endpoint == "" || r.TokenFile == "" || r.Journal == "" || !canonicalTier2StageHex(r.JournalLineage) ||
		a.RepositoryIdentityReview == nil || !a.RepositoryIdentityReview.Valid() || a.RepositoryIdentityReview.GarmID != c.RepositoryID ||
		!slices.Contains(r.RepositoryIDs, c.RepositoryID) || !slices.Contains(r.Providers, c.Spec.ProviderName) ||
		c.Spec.TemplateID == 0 || garmapi.DisabledPoolSpecFingerprint(c.Spec) == "" ||
		!admission.ValidOnboardingProfileID(c.TargetID) || !tier2StockForgeLabel(c.ForgeEndpoint) ||
		!canonicalTier2StageHex(c.ServerLeafSHA256) || c.WriterTokenFile == "" || c.WriterTokenFile == r.TokenFile ||
		c.WriterTLS.Key == "" || c.WriterTLS.Key == r.TLS.Key {
		return empty, false
	}
	if a.EnableExperimentalGarmManagement != (c.SettingsWriter != nil) ||
		(c.SettingsWriter != nil && (c.ManualHandoff == nil || !r.ExclusiveSettingsWriter || !r.QualifiedAdmissionRouting ||
			len(r.RepositoryIDs) != 1 || len(r.PoolIDs) != 1 || c.SettingsWriter.TokenFile == "" ||
			c.SettingsWriter.TLS.Key == "" || c.SettingsWriter.TLS.Key == r.TLS.Key || c.SettingsWriter.TLS.Key == c.WriterTLS.Key)) {
		return empty, false
	}
	if c.ManualHandoff == nil {
		if !garmmanagement.ValidOriginalRegistrationRecoveryScope(c.OriginRequestID, c.RepositoryID) {
			return empty, false
		}
	} else if !c.ManualHandoff.Valid() || c.OriginRequestID != "" || a.Tier2RepoOrigin != nil ||
		r.RepositoryPreactivationOriginRequestID != nil || r.OriginalRegistrationRecoveryRequestID != nil || o.DormantLinkage != nil {
		return empty, false
	}
	if r.RepositoryPreactivationOriginRequestID != nil && *r.RepositoryPreactivationOriginRequestID != c.OriginRequestID ||
		r.OriginalRegistrationRecoveryRequestID != nil && *r.OriginalRegistrationRecoveryRequestID != c.OriginRequestID {
		return empty, false
	}
	setup, ok := a.IncusSetup.Targets[c.TargetID]
	profile, profileOK := o.Profiles[setup.Profile]
	target, targetOK := o.Targets[c.CredentialRef]
	if !ok || !profileOK || !targetOK || profile.Endpoint != target.Endpoint || profile.Project != target.Project ||
		(profile.ServerKeySHA256 != "" && target.ServerKeySHA256 != "" && profile.ServerKeySHA256 != target.ServerKeySHA256) {
		return empty, false
	}
	pin := admission.Tier2StockStageTargetPin{HostID: c.HostID, CredentialRef: c.CredentialRef, Endpoint: target.Endpoint,
		Project: target.Project, StoragePool: target.StoragePool, DaemonSPKISHA256: target.ServerKeySHA256}
	if c.DormantGroup != nil &&
		(o.DormantLinkage != nil || !tier2StockStageGroupScope(c, pin).Valid()) {
		return empty, false
	}
	return pin, pin.Valid()
}

func tier2StockStageGroupScope(c *tier2StockStageConfiguration, pin admission.Tier2StockStageTargetPin) adminview.GuidedDormantLinkageScope {
	g := c.DormantGroup
	return adminview.GuidedDormantLinkageScope{
		TargetID: c.TargetID, HostID: c.HostID, ConnectionID: g.ConnectionID, CredentialRef: c.CredentialRef,
		Project: pin.Project, Provider: c.Spec.ProviderName, Actor: g.Actor, GroupID: g.GroupID,
		// Dynamic group evidence loads current policy at review, never from config.
	}
}

func canonicalTier2StageHex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

func tier2StockForgeLabel(s string) bool {
	if s == "" || len(s) > 128 || strings.TrimSpace(s) != s || strings.ContainsAny(s, "/\\?#") {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func tier2PinStockStageTLS(config *tls.Config, digest string) error {
	raw, err := hex.DecodeString(digest)
	if config == nil || config.RootCAs == nil || config.InsecureSkipVerify || config.VerifyConnection != nil ||
		err != nil || !canonicalTier2StageHex(digest) {
		return adminview.ErrConfiguration
	}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
			return adminview.ErrConfiguration
		}
		actual := sha256.Sum256(state.PeerCertificates[0].Raw)
		if !bytes.Equal(actual[:], raw) {
			return adminview.ErrConfiguration
		}
		return nil
	}
	return nil
}

func openTier2StockStageManagers(a *adminConfiguration, inventoryToken, ledger string) (reader, writer *garmmanagement.Manager, release func(), resultErr error) {
	noop := func() {}
	_, ok := tier2StockStagePin(a)
	if !ok {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	if a == nil || a.Tier2StockStage == nil {
		return nil, nil, noop, nil
	}
	r, c := a.GarmManagement, a.Tier2StockStage
	journalAbs, e1 := filepath.Abs(r.Journal)
	ledgerAbs, e2 := filepath.Abs(ledger)
	if e1 != nil || e2 != nil || ledger == "" || journalAbs == ledgerAbs {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	read, err := securefiles.Read(r.TokenFile, 16384)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	defer clear(read)
	write, err := securefiles.Read(c.WriterTokenFile, 16384)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	defer clear(write)
	rt, wt := string(bytes.TrimSpace(read)), string(bytes.TrimSpace(write))
	if rt == "" || wt == "" || rt == wt || strings.TrimSpace(inventoryToken) == "" ||
		rt == strings.TrimSpace(inventoryToken) || wt == strings.TrimSpace(inventoryToken) {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	for _, p := range []string{a.TokenFile, a.ManagementTokenFile, a.IncusSetup.TokenFile} {
		raw, err := securefiles.Read(p, 256)
		if err != nil {
			return nil, nil, noop, adminview.ErrConfiguration
		}
		value := string(bytes.TrimSpace(raw))
		clear(raw)
		if value == "" || value == rt || value == wt {
			return nil, nil, noop, adminview.ErrConfiguration
		}
	}
	readTLS, err := securefiles.LoadTLS(r.TLS)
	if err != nil || tier2PinStockStageTLS(readTLS, c.ServerLeafSHA256) != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	writeTLS, err := securefiles.LoadTLS(c.WriterTLS)
	if err != nil || tier2PinStockStageTLS(writeTLS, c.ServerLeafSHA256) != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	if len(readTLS.Certificates) != 1 || len(writeTLS.Certificates) != 1 ||
		readTLS.Certificates[0].Leaf == nil || writeTLS.Certificates[0].Leaf == nil ||
		bytes.Equal(readTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo, writeTLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo) {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	readCfg := garmapi.ManagementConfig{Endpoint: r.Endpoint, Token: rt, Trust: readTLS, Providers: []string{c.Spec.ProviderName}, RepositoryIDs: []string{c.RepositoryID}}
	readClient, err := garmapi.NewManagement(readCfg)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	defer func() {
		if resultErr != nil {
			readClient.Close()
		}
	}()
	writeCfg := readCfg
	writeCfg.Token, writeCfg.Trust = wt, writeTLS
	writeClient, err := garmapi.NewStockPoolStageClient(writeCfg, c.Spec)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	defer func() {
		if resultErr != nil {
			writeClient.Close()
		}
	}()
	journal, err := garmmanagement.OpenJournal(r.Journal, r.JournalLineage)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	defer func() {
		if resultErr != nil {
			_ = journal.Close()
		}
	}()
	reader, err = garmmanagement.New(readClient, journal)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	writer, err = garmmanagement.New(writeClient, journal)
	if err != nil {
		return nil, nil, noop, adminview.ErrConfiguration
	}
	return reader, writer, func() { writeClient.Close(); readClient.Close(); _ = journal.Close() }, nil
}

type tier2StockStageRuntime struct {
	target          string
	registrationID  string
	handoff         *garmmanagement.StockRepositoryHandoff
	stager          *garmmanagement.ReviewedTier2StockStager
	checkEnrollment func(context.Context) (admission.Tier2LinkEnrollmentRef, error)
}

func buildTier2StockStageRuntime(a *adminConfiguration, store *admission.SQLiteStore, github *demandobserver.RepositoryIdentityReader, inventoryToken, ledger string) (*tier2StockStageRuntime, func(), error) {
	noop := func() {}
	if a == nil || a.Tier2StockStage == nil {
		return nil, noop, nil
	}
	pin, ok := tier2StockStagePin(a)
	if !ok || store == nil || github == nil {
		return nil, noop, adminview.ErrConfiguration
	}
	reader, writer, close, err := openTier2StockStageManagers(a, inventoryToken, ledger)
	if err != nil {
		return nil, noop, err
	}
	c := a.Tier2StockStage
	registrationID := c.OriginRequestID
	var handoff *garmmanagement.StockRepositoryHandoff
	if c.ManualHandoff != nil {
		handoff, err = garmmanagement.NewStockRepositoryHandoff(reader, github, *a.RepositoryIdentityReview, c.ForgeEndpoint, *c.ManualHandoff)
		if err != nil {
			close()
			return nil, noop, adminview.ErrConfiguration
		}
		registrationID = handoff.LinkID()
	}
	var stageHost string
	if c.PoolRecipeID != "" {
		stageHost = pin.HostID
	}
	stager, err := garmmanagement.NewReviewedTier2StockStager(reader, writer, github, garmmanagement.Tier2StockStageScope{
		PoolRecipeID: c.PoolRecipeID, HostID: stageHost, OriginRequestID: registrationID, RepositoryID: c.RepositoryID, ForgeEndpoint: c.ForgeEndpoint, Spec: c.Spec, ManualHandoff: handoff,
	})
	if err != nil {
		close()
		return nil, noop, adminview.ErrConfiguration
	}
	return &tier2StockStageRuntime{c.TargetID, registrationID, handoff, stager, func(ctx context.Context) (admission.Tier2LinkEnrollmentRef, error) {
		return store.Tier2StockStageEnrollment(ctx, pin)
	}}, close, nil
}
