package garmapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// StockRegistrationReadbackScope is constructed from the canonical, positively
// acknowledged local registration and its independently configured exact UUID.
// It carries no bearer token, hook secret, or authority to send a write.
type StockRegistrationReadbackScope struct {
	RepositoryID, ControllerID, Owner, Name, ForgeEndpoint, CredentialName string
	CredentialID                                                           uint64
}

func (s StockRegistrationReadbackScope) valid() bool {
	nonzero := func(id string) bool { return managementID(id) && id != "00000000-0000-0000-0000-000000000000" }
	exactText := func(v string, limit int) bool {
		return boundedSettingText(v, limit) && v != "" && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "/\\?#")
	}
	return nonzero(s.RepositoryID) && nonzero(s.ControllerID) &&
		exactText(s.Owner, 100) && exactText(s.Name, 100) && exactText(s.ForgeEndpoint, 128) &&
		exactText(s.CredentialName, 128) && s.CredentialID > 0 && s.CredentialID < 1<<53
}

// PermitsStockRegistrationReadback checks only installed local configuration;
// it is not proof of the remote controller or repository identity.
func (m *ManagementClient) PermitsStockRegistrationReadback(repositoryID string) bool {
	return m != nil && m.client != nil && !m.writes && !m.disabledPoolCreation && !m.stockDisabledPoolCreation && m.stockStageSpecFingerprint == "" &&
		m.managedSource == nil && m.managedIdentity == "" && m.repositories[repositoryID]
}

// VerifyStockRegistrationReadback uses exactly the existing authenticated
// endpoint and one already allowlisted UUID on stock v0.2.2. It observes the
// controller on both sides of the exact repository GET. It cannot discover
// authority by slug, establish an original acknowledgement, or dispatch writes.
func (m *ManagementClient) VerifyStockRegistrationReadback(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool) error {
	return m.verifyStockRegistrationReadback(ctx, s, guard, nil)
}

// verifyStockRegistrationReadback optionally observes a fixed read within the
// first and last exact controller checks. Such a read already holds m.mu.
func (m *ManagementClient) verifyStockRegistrationReadback(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool, within func() error) error {
	if ctx == nil || ctx.Err() != nil || guard == nil || !s.valid() || !m.PermitsStockRegistrationReadback(s.RepositoryID) ||
		!guard() || !m.mu.lockContext(ctx) {
		return ErrManagementUnsafe
	}
	defer m.mu.Unlock()
	checkController := func() bool {
		f, err := m.exchangeBeforeSource(ctx, http.MethodGet, "/controller", nil, guard)
		if err != nil || !canonicalManagementFields(f, "controller_id", "version") {
			return false
		}
		id, err := textField(f, "controller_id", true)
		version, versionErr := textField(f, "version", true)
		return err == nil && versionErr == nil && id == s.ControllerID && (version == "0.2.2" || version == "v0.2.2")
	}
	if !checkController() {
		return ErrManagementUnsafe
	}
	f, err := m.exchangeBeforeSource(ctx, http.MethodGet, "/repositories/"+s.RepositoryID, nil, guard)
	if err != nil || !canonicalManagementFields(f, "id", "owner", "name", "credentials_name", "credentials_id", "credentials", "endpoint") {
		return ErrManagementUnsafe
	}
	for k, want := range map[string]string{"id": s.RepositoryID, "owner": s.Owner, "name": s.Name, "credentials_name": s.CredentialName} {
		actual, err := textField(f, k, true)
		if err != nil || actual != want {
			return ErrManagementUnsafe
		}
	}
	credentialID, idErr := number(f, "credentials_id", true)
	credential, credentialErr := row(f["credentials"])
	if idErr != nil || credentialErr != nil || credentialID != s.CredentialID ||
		!canonicalManagementFields(credential, "id", "name", "forge_type", "auth-type", "endpoint") ||
		!stockRegistrationEndpoint(f["endpoint"], s.ForgeEndpoint) || !stockRegistrationEndpoint(credential["endpoint"], s.ForgeEndpoint) {
		return ErrManagementUnsafe
	}
	nestedID, err := number(credential, "id", true)
	if err != nil || nestedID != s.CredentialID {
		return ErrManagementUnsafe
	}
	for k, want := range map[string]string{"name": s.CredentialName, "forge_type": "github", "auth-type": "app"} {
		actual, err := textField(credential, k, true)
		if err != nil || actual != want {
			return ErrManagementUnsafe
		}
	}
	if (within != nil && (!guard() || within() != nil)) || !checkController() || ctx.Err() != nil || !guard() {
		return ErrManagementUnsafe
	}
	return nil
}

func stockRegistrationEndpoint(raw json.RawMessage, name string) bool {
	f, err := row(raw)
	if err != nil || !canonicalManagementFields(f, "name", "endpoint_type", "base_url", "api_base_url") {
		return false
	}
	for k, want := range map[string]string{"name": name, "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"} {
		actual, err := textField(f, k, true)
		if err != nil || (actual != want && ((k != "base_url" && k != "api_base_url") || actual != want+"/")) {
			return false
		}
	}
	return true
}
