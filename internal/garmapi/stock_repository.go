package garmapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// StockRepositoryRecipe is server-owned. Only GitHub.com App credentials are
// supported. Neither the browser nor a job can supply any of these values.
type StockRepositoryRecipe struct {
	ControllerID   string `json:"controller_id"`
	CredentialID   uint64 `json:"credential_id"`
	CredentialName string `json:"credential_name"`
	EndpointName   string `json:"endpoint_name"`
}

func (r StockRepositoryRecipe) Valid() bool {
	return managementID(r.ControllerID) && r.ControllerID != "00000000-0000-0000-0000-000000000000" && r.CredentialID > 0 && r.CredentialID < 1<<53 && boundedSettingText(r.CredentialName, 128) &&
		boundedSettingText(r.EndpointName, 128) && strings.TrimSpace(r.CredentialName) == r.CredentialName &&
		strings.TrimSpace(r.EndpointName) == r.EndpointName
}

type StockRepositoryIdentity struct{ Owner, Name string }

func (r StockRepositoryIdentity) Valid() bool {
	return stockRepoSegment(r.Owner, false) && stockRepoSegment(r.Name, true)
}
func stockRepoSegment(v string, punctuation bool) bool {
	if len(v) < 1 || len(v) > 100 || v == "." || v == ".." {
		return false
	}
	for i, c := range v {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if (i > 0 || punctuation) && (c == '.' || c == '-' || c == '_') {
			continue
		}
		return false
	}
	return true
}

func (m *ManagementClient) StockRepositoryEnrollmentEnabled() bool {
	return m != nil && m.writes && m.stockRepositoryEnrollment && m.managedSource == nil && m.managedIdentity == ""
}

func stockEndpoint(data json.RawMessage, name string) bool {
	f, e := row(data)
	if e != nil || !canonicalManagementFields(f, "name", "endpoint_type", "base_url", "api_base_url") {
		return false
	}
	for k, want := range map[string]string{"name": name, "endpoint_type": "github", "base_url": "https://github.com", "api_base_url": "https://api.github.com"} {
		value, e := textField(f, k, true)
		if e != nil || (value != want && (k != "base_url" && k != "api_base_url" || value != want+"/")) {
			return false
		}
	}
	return true
}

func stockAppCredential(f map[string]json.RawMessage, c StockRepositoryRecipe) bool {
	if !canonicalManagementFields(f, "id", "name", "forge_type", "auth-type", "endpoint") {
		return false
	}
	id, e := number(f, "id", true)
	if e != nil || id != c.CredentialID || !stockEndpoint(f["endpoint"], c.EndpointName) {
		return false
	}
	for key, want := range map[string]string{"name": c.CredentialName, "forge_type": "github", "auth-type": "app"} {
		value, e := textField(f, key, true)
		if e != nil || value != want {
			return false
		}
	}
	return true
}

func (m *ManagementClient) checkStockRepositoryController(ctx context.Context, recipe StockRepositoryRecipe) bool {
	f, e := m.exchange(ctx, http.MethodGet, "/controller", nil)
	if e != nil || !canonicalManagementFields(f, "controller_id", "version") {
		return false
	}
	id, e := textField(f, "controller_id", true)
	version, e2 := textField(f, "version", true)
	return e == nil && e2 == nil && id == recipe.ControllerID && (version == "v0.2.2" || version == "0.2.2")
}

func (m *ManagementClient) stockRepoPreflight(ctx context.Context, i StockRepositoryIdentity, recipe StockRepositoryRecipe) error {
	if !m.checkStockRepositoryController(ctx, recipe) {
		return ErrManagementUnsafe
	}
	f, e := m.exchange(ctx, http.MethodGet, "/github/credentials/"+strconv.FormatUint(recipe.CredentialID, 10), nil)
	if e != nil || !stockAppCredential(f, recipe) {
		return ErrManagementUnsafe
	}
	q := url.Values{"owner": {i.Owner}, "name": {i.Name}, "endpoint": {recipe.EndpointName}}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, m.base+"/repositories?"+q.Encode(), nil)
	if e != nil {
		return ErrManagement
	}
	req.Header.Set("Authorization", "Bearer "+m.client.token)
	req.Header.Set("Accept", "application/json")
	resp, e := m.client.http.Do(req)
	if e != nil {
		return ErrManagement
	}
	defer resp.Body.Close()
	body, e := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if e != nil || ctx.Err() != nil || resp.StatusCode != http.StatusOK || len(body) > 2<<20 || !utf8.Valid(body) {
		return ErrManagement
	}
	trim := bytes.TrimSpace(body)
	var rows []json.RawMessage
	if len(trim) == 0 || trim[0] != '[' || json.Unmarshal(trim, &rows) != nil {
		return ErrManagement
	}
	// Refuse all nonempty responses. Stock list filtering can be case-sensitive;
	// the create API still detects a case-insensitive collision at dispatch.
	if len(rows) != 0 {
		return ErrManagementConflict
	}
	return nil
}

func (m *ManagementClient) ReviewStockRepositoryCreate(ctx context.Context, i StockRepositoryIdentity, recipe StockRepositoryRecipe) error {
	if !m.StockRepositoryEnrollmentEnabled() {
		return ErrManagementDisabled
	}
	if !i.Valid() || !recipe.Valid() {
		return ErrManagementUnsafe
	}
	if !m.mu.lockContext(ctx) {
		return ErrManagementNotDispatched
	}
	defer m.mu.Unlock()
	return m.stockRepoPreflight(ctx, i, recipe)
}

func stockRepository(f map[string]json.RawMessage, id string, i StockRepositoryIdentity, c StockRepositoryRecipe) (ManagedRepository, error) {
	if !managementID(id) || id == "00000000-0000-0000-0000-000000000000" ||
		!canonicalManagementFields(f, "id", "owner", "name", "credentials_name", "credentials_id", "credentials", "endpoint", "agent_mode", "pool_balancing_type") ||
		!stockEndpoint(f["endpoint"], c.EndpointName) {
		return ManagedRepository{}, ErrManagementOutcomeUnknown
	}
	for k, want := range map[string]string{"id": id, "owner": i.Owner, "name": i.Name, "credentials_name": c.CredentialName, "pool_balancing_type": "roundrobin"} {
		v, e := textField(f, k, true)
		if e != nil || v != want {
			return ManagedRepository{}, ErrManagementOutcomeUnknown
		}
	}
	credID, e := number(f, "credentials_id", true)
	cred, e2 := row(f["credentials"])
	if e != nil || e2 != nil || credID != c.CredentialID || !stockAppCredential(cred, c) || string(f["agent_mode"]) != "false" {
		return ManagedRepository{}, ErrManagementOutcomeUnknown
	}
	return ManagedRepository{ID: id, Owner: i.Owner, Name: i.Name, Balancer: "roundrobin", Fingerprint: managementFingerprint(f)}, nil
}

// PostStockRepository has one fixed write. A UUID from a malformed response is
// NOT an acknowledgement. The manager journals intent before entering here.
func (m *ManagementClient) PostStockRepository(ctx context.Context, i StockRepositoryIdentity, r StockRepositoryRecipe, secret string) (string, error) {
	if !m.StockRepositoryEnrollmentEnabled() {
		return "", ErrManagementNotDispatched
	}
	if !i.Valid() || !r.Valid() || len(secret) < 16 || len(secret) > 1024 || !boundedSettingText(secret, 1024) {
		return "", ErrManagementNotDispatched
	}
	if !m.mu.lockContext(ctx) {
		return "", ErrManagementNotDispatched
	}
	defer m.mu.Unlock()
	if e := m.stockRepoPreflight(ctx, i, r); e != nil {
		return "", ErrManagementNotDispatched
	}
	f, e := m.exchange(ctx, http.MethodPost, "/repositories", struct {
		Owner           string `json:"owner"`
		Name            string `json:"name"`
		CredentialsName string `json:"credentials_name"`
		WebhookSecret   string `json:"webhook_secret"`
		Balancer        string `json:"pool_balancer_type"`
		ForgeType       string `json:"forge_type"`
		AgentMode       bool   `json:"agent_mode"`
	}{i.Owner, i.Name, r.CredentialName, secret, "roundrobin", "github", false})
	if e != nil {
		return "", ErrManagementOutcomeUnknown
	}
	id, e := textField(f, "id", true)
	if e != nil {
		return "", ErrManagementOutcomeUnknown
	}
	if _, e = stockRepository(f, id, i, r); e != nil {
		return "", e
	}
	return id, nil
}

// ReadStockRepository reads one journal-authorized UUID and verifies all
// observable bindings. It does not discover or recover an unknown UUID.
func (m *ManagementClient) ReadStockRepository(ctx context.Context, id string, i StockRepositoryIdentity, r StockRepositoryRecipe) (ManagedRepository, error) {
	if !m.StockRepositoryEnrollmentEnabled() || !managementID(id) || !i.Valid() || !r.Valid() {
		return ManagedRepository{}, ErrManagementUnsafe
	}
	if !m.mu.lockContext(ctx) {
		return ManagedRepository{}, ErrManagementOutcomeUnknown
	}
	defer m.mu.Unlock()
	if !m.checkStockRepositoryController(ctx, r) {
		return ManagedRepository{}, ErrManagementOutcomeUnknown
	}
	f, e := m.exchange(ctx, http.MethodGet, "/repositories/"+id, nil)
	if e != nil {
		return ManagedRepository{}, ErrManagementOutcomeUnknown
	}
	return stockRepository(f, id, i, r)
}

// StockNewRepositoryPoolScope makes an isolated, one-repository view. The
// coordinator must supply a journal-confirmed repository UUID and hold the
// same write gate. This is never installed as part of the global allowlist.
func (m *ManagementClient) StockNewRepositoryPoolScope(id string) (*ManagementClient, error) {
	if !m.StockRepositoryEnrollmentEnabled() || !m.stockDisabledPoolCreation || !managementID(id) || id == "00000000-0000-0000-0000-000000000000" {
		return nil, ErrManagementUnsafe
	}
	return &ManagementClient{client: m.client, base: m.base, pools: map[string]bool{}, repositories: map[string]bool{id: true}, writes: true, stockDisabledPoolCreation: true, discoveryGate: make(chan struct{}, 1)}, nil
}

// StockExistingRepositoryPoolScope creates a read-only, one-repository view.
// Its caller must derive id from the journal's original positive ACK. The view
// carries no write/enrollment capability and cannot modify the original scope.
func (m *ManagementClient) StockExistingRepositoryPoolScope(id string) (*ManagementClient, error) {
	if !m.StockRepositoryEnrollmentEnabled() || !m.stockDisabledPoolCreation || !managementID(id) ||
		id == "00000000-0000-0000-0000-000000000000" {
		return nil, ErrManagementUnsafe
	}
	return &ManagementClient{client: m.client, base: m.base, pools: map[string]bool{}, repositories: map[string]bool{id: true}, discoveryGate: make(chan struct{}, 1)}, nil
}
