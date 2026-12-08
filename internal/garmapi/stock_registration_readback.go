package garmapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// StockRegistrationReadbackScope is constructed from the canonical, positively
// acknowledged local registration and its independently configured exact UUID.
// It carries no bearer token, hook secret, or authority to send a write.
type StockRegistrationReadbackScope struct {
	RepositoryID, ControllerID, Owner, Name, ForgeEndpoint, CredentialName string
	CredentialID                                                           uint64
	CredentialUpdatedAt                                                    time.Time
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

// VerifyStockRegistrationHandoff reads the exact commissioned registration and
// the complete native result for its forge/owner/name. A removal requires both
// native object-not-found and no matching registration, under the same admin
// credential and controller pin. This observes registration state only.
func (m *ManagementClient) VerifyStockRegistrationHandoff(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool, removed bool) error {
	if s.CredentialUpdatedAt.IsZero() {
		return ErrManagementUnsafe
	}
	return m.checkStockRegistration(ctx, s, guard, nil, true, removed)
}

// verifyStockRegistrationReadback optionally observes a fixed read within the
// first and last exact controller checks. Such a read already holds m.mu.
func (m *ManagementClient) verifyStockRegistrationReadback(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool, within func() error) error {
	return m.checkStockRegistration(ctx, s, guard, within, false, false)
}

func (m *ManagementClient) checkStockRegistration(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool, within func() error, manual, removed bool) error {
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
	if removed {
		status, raw, err := m.stockRegistrationRead(ctx, "/repositories/"+s.RepositoryID, guard)
		f, decodeErr := row(raw)
		kind, kindErr := textField(f, "error", true)
		details, detailsErr := textField(f, "details", true)
		if err != nil || decodeErr != nil || status != http.StatusNotFound || len(f) != 2 || kindErr != nil || detailsErr != nil ||
			kind != "Not Found" || !strings.HasPrefix(details, "error fetching repository: ") {
			return ErrManagementUnsafe
		}
	} else {
		f, err := m.exchangeBeforeSource(ctx, http.MethodGet, "/repositories/"+s.RepositoryID, nil, guard)
		if err != nil || !stockRegistrationMatches(f, s) {
			return ErrManagementUnsafe
		}
	}
	if manual && !m.stockRegistrationListMatches(ctx, s, guard, removed) {
		return ErrManagementUnsafe
	}
	if (within != nil && (!guard() || within() != nil)) || !checkController() || ctx.Err() != nil || !guard() {
		return ErrManagementUnsafe
	}
	return nil
}

func stockRegistrationMatches(f map[string]json.RawMessage, s StockRegistrationReadbackScope) bool {
	if !canonicalManagementFields(f, "id", "owner", "name", "credentials_name", "credentials_id", "credentials", "endpoint") {
		return false
	}
	for k, want := range map[string]string{"id": s.RepositoryID, "owner": s.Owner, "name": s.Name, "credentials_name": s.CredentialName} {
		actual, err := textField(f, k, true)
		if err != nil || actual != want {
			return false
		}
	}
	credentialID, idErr := number(f, "credentials_id", true)
	credential, credentialErr := row(f["credentials"])
	if idErr != nil || credentialErr != nil || credentialID != s.CredentialID ||
		!canonicalManagementFields(credential, "id", "name", "forge_type", "auth-type", "endpoint", "updated_at") ||
		!stockRegistrationEndpoint(f["endpoint"], s.ForgeEndpoint) || !stockRegistrationEndpoint(credential["endpoint"], s.ForgeEndpoint) {
		return false
	}
	nestedID, err := number(credential, "id", true)
	if err != nil || nestedID != s.CredentialID {
		return false
	}
	for k, want := range map[string]string{"name": s.CredentialName, "forge_type": "github", "auth-type": "app"} {
		actual, err := textField(credential, k, true)
		if err != nil || actual != want {
			return false
		}
	}
	if !s.CredentialUpdatedAt.IsZero() {
		version, err := textField(credential, "updated_at", true)
		at, parseErr := time.Parse(time.RFC3339Nano, version)
		if err != nil || parseErr != nil || !at.Equal(s.CredentialUpdatedAt) {
			return false
		}
	}
	return true
}

func (m *ManagementClient) stockRegistrationListMatches(ctx context.Context, s StockRegistrationReadbackScope, guard func() bool, removed bool) bool {
	query := url.Values{"owner": {s.Owner}, "name": {s.Name}, "endpoint": {s.ForgeEndpoint}}
	status, raw, err := m.stockRegistrationRead(ctx, "/repositories?"+query.Encode(), guard)
	var rows []json.RawMessage
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &rows) != nil || rows == nil {
		return false
	}
	if removed {
		return len(rows) == 0
	}
	if len(rows) != 1 {
		return false
	}
	f, err := row(rows[0])
	return err == nil && stockRegistrationMatches(f, s)
}

func (m *ManagementClient) stockRegistrationRead(ctx context.Context, path string, guard func() bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.base+path, nil)
	if err != nil || !guard() {
		return 0, nil, ErrManagementUnsafe
	}
	req.Header.Set("Authorization", "Bearer "+m.client.token)
	req.Header.Set("Accept", "application/json")
	res, err := m.client.http.Do(req)
	if err != nil {
		return 0, nil, ErrManagementUnsafe
	}
	defer res.Body.Close()
	content, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || content != "application/json" || len(res.Header.Values("Content-Type")) != 1 {
		return 0, nil, ErrManagementUnsafe
	}
	const maximum = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, maximum+1))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 || len(raw) > maximum || !utf8.Valid(raw) || ctx.Err() != nil || !guard() {
		return 0, nil, ErrManagementUnsafe
	}
	return res.StatusCode, raw, nil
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
