package garmapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	RepositoryOriginProtocol          = "garm-repository-origin/v1"
	repositoryOriginCapabilitiesPath  = "/api/v1/origin/capabilities"
	repositoryOriginCreatePath        = "/api/v1/origin/repositories"
	repositoryOriginReceiptPathPrefix = "/api/v1/origin/repositories/receipts/"
	repositoryOriginExactPathPrefix   = "/api/v1/origin/repositories/"
	repositoryOriginMaxBody           = 32 << 10
)

var (
	// ErrOriginCapabilityUnsupported indicates the target GARM server (such as
	// stock GARM v0.2.2) does not expose atomic request-keyed repository
	// origination with immutable numeric GitHub identity binding. Callers must
	// fail closed and preserve manual stock registration rather than falling
	// back to stock POST /api/v1/repositories or adopting a slug/UUID.
	ErrOriginCapabilityUnsupported = errors.New("upstream GARM server does not support atomic original repository acknowledgment; use manual stock administration")
	// ErrOriginConflict indicates a duplicate or conflicting repository,
	// credential revision, or identity binding. Never adopt conflicting rows.
	ErrOriginConflict = errors.New("repository origin request conflicted with existing state; no row adopted")
	// ErrOriginAmbiguous indicates a lost, partial, or non-canonical response.
	// Callers must hold and use read-only receipt lookup, never retry POST.
	ErrOriginAmbiguous = errors.New("repository origin outcome unknown; hold and query read-only receipt")
)

var originUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var originSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type RepositoryOriginClientConfig struct {
	Endpoint string
	Token    string
	Trust    *tls.Config
}

// RepositoryOriginClient talks ONLY to a compatible origin-acknowledgment
// endpoint speaking garm-repository-origin/v1. It has no stock POST fallback,
// no slug lookup, and no activation method.
type RepositoryOriginClient struct {
	endpoint string
	token    string
	client   *http.Client
	tr       *http.Transport
}

func NewRepositoryOriginClient(cfg RepositoryOriginClientConfig) (*RepositoryOriginClient, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		strings.TrimSpace(cfg.Token) == "" || cfg.Trust == nil || cfg.Trust.RootCAs == nil || cfg.Trust.InsecureSkipVerify {
		return nil, ErrManagementUnsafe
	}
	tlsCfg := cfg.Trust.Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	tr := &http.Transport{
		TLSClientConfig:        tlsCfg,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 4096,
	}
	return &RepositoryOriginClient{
		endpoint: strings.TrimRight(cfg.Endpoint, "/"),
		token:    strings.TrimSpace(cfg.Token),
		tr:       tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrOriginAmbiguous
			},
		},
	}, nil
}

func (c *RepositoryOriginClient) Close() {
	if c != nil && c.tr != nil {
		c.tr.CloseIdleConnections()
	}
}

type RepositoryOriginCapabilities struct {
	Protocol                       string `json:"protocol"`
	AtomicRequestKeyedAck          bool   `json:"atomic_request_keyed_ack"`
	ImmutableGitHubIdentityBinding bool   `json:"immutable_github_identity_binding"`
	DormantDefault                 bool   `json:"dormant_default"`
	RepositoryRemoval              bool   `json:"repository_removal,omitempty"`
}

// ProbeOriginCapabilities verifies the upstream server implements
// garm-repository-origin/v1 and returns its advertised capability flags.
func (c *RepositoryOriginClient) ProbeOriginCapabilities(ctx context.Context) (RepositoryOriginCapabilities, error) {
	var empty RepositoryOriginCapabilities
	if c == nil || ctx == nil || ctx.Err() != nil {
		return empty, ErrOriginAmbiguous
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+repositoryOriginCapabilitiesPath, nil)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return empty, ErrOriginCapabilityUnsupported
	}
	if resp.StatusCode != http.StatusOK {
		return empty, ErrOriginAmbiguous
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, repositoryOriginMaxBody+1))
	if err != nil || len(body) == 0 || len(body) > repositoryOriginMaxBody {
		return empty, ErrOriginAmbiguous
	}
	var caps RepositoryOriginCapabilities
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&caps) != nil || dec.Decode(new(any)) != io.EOF {
		return empty, ErrOriginCapabilityUnsupported
	}
	if caps.Protocol != RepositoryOriginProtocol || !caps.AtomicRequestKeyedAck ||
		!caps.ImmutableGitHubIdentityBinding || !caps.DormantDefault {
		return empty, ErrOriginCapabilityUnsupported
	}
	return caps, nil
}

// ProbeOriginCapability verifies that the upstream server explicitly implements
// garm-repository-origin/v1 with atomic request-keyed receipts, numeric GitHub
// identity binding, and dormant default. Stock GARM v0.2.2 returns 404/405 and
// fails closed with ErrOriginCapabilityUnsupported.
func (c *RepositoryOriginClient) ProbeOriginCapability(ctx context.Context) error {
	_, err := c.ProbeOriginCapabilities(ctx)
	return err
}

type RepositoryOriginRequest struct {
	Protocol           string `json:"protocol"`
	RequestID          string `json:"request_id"`
	ControllerID       string `json:"controller_id"`
	GitHubHost         string `json:"github_host"`
	GitHubRepositoryID int64  `json:"github_repository_id"`
	GitHubOwnerID      int64  `json:"github_owner_id"`
	Owner              string `json:"owner"`
	Name               string `json:"name"`
	CredentialID       uint64 `json:"credential_id"`
	CredentialName     string `json:"credential_name"`
	CredentialRevision string `json:"credential_revision"`
	ForgeEndpoint      string `json:"forge_endpoint"`
	Dormant            bool   `json:"dormant"`
}

func (r RepositoryOriginRequest) Valid() bool {
	return r.Protocol == RepositoryOriginProtocol &&
		validOriginUUID(r.RequestID) && validOriginUUID(r.ControllerID) &&
		r.GitHubHost != "" && r.GitHubRepositoryID > 0 && r.GitHubOwnerID > 0 &&
		r.Owner != "" && r.Name != "" && r.CredentialID > 0 &&
		r.CredentialName != "" && r.CredentialRevision != "" &&
		r.ForgeEndpoint != "" && r.Dormant
}

func (r RepositoryOriginRequest) PayloadSHA256() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type RepositoryOriginAck struct {
	Protocol           string `json:"protocol"`
	RequestID          string `json:"request_id"`
	PayloadSHA256      string `json:"payload_sha256"`
	UUID               string `json:"uuid"`
	ControllerID       string `json:"controller_id"`
	GitHubHost         string `json:"github_host"`
	GitHubRepositoryID int64  `json:"github_repository_id"`
	GitHubOwnerID      int64  `json:"github_owner_id"`
	Owner              string `json:"owner"`
	Name               string `json:"name"`
	CredentialID       uint64 `json:"credential_id"`
	CredentialName     string `json:"credential_name"`
	CredentialRevision string `json:"credential_revision"`
	ForgeEndpoint      string `json:"forge_endpoint"`
	Dormant            bool   `json:"dormant"`
}

func (a RepositoryOriginAck) Matches(req RepositoryOriginRequest) bool {
	return a.Protocol == RepositoryOriginProtocol &&
		a.RequestID == req.RequestID &&
		originSHA256Pattern.MatchString(a.PayloadSHA256) &&
		a.PayloadSHA256 == req.PayloadSHA256() &&
		validOriginUUID(a.UUID) &&
		a.ControllerID == req.ControllerID &&
		a.GitHubHost == req.GitHubHost &&
		a.GitHubRepositoryID == req.GitHubRepositoryID &&
		a.GitHubOwnerID == req.GitHubOwnerID &&
		a.Owner == req.Owner &&
		a.Name == req.Name &&
		a.CredentialID == req.CredentialID &&
		a.CredentialName == req.CredentialName &&
		a.CredentialRevision == req.CredentialRevision &&
		a.ForgeEndpoint == req.ForgeEndpoint &&
		a.Dormant
}

func validOriginUUID(id string) bool {
	return originUUIDPattern.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

// CreateRepositoryOrigin sends one request-keyed dormant repository creation
// with immutable GitHub identity binding. It never retries and never falls
// back to stock POST /api/v1/repositories.
func (c *RepositoryOriginClient) CreateRepositoryOrigin(ctx context.Context, req RepositoryOriginRequest) (RepositoryOriginAck, error) {
	var empty RepositoryOriginAck
	if c == nil || ctx == nil || ctx.Err() != nil || !req.Valid() {
		return empty, ErrOriginAmbiguous
	}
	wire := struct {
		RepositoryOriginRequest
		PayloadSHA256 string `json:"payload_sha256"`
	}{req, req.PayloadSHA256()}
	body, err := json.Marshal(wire)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+repositoryOriginCreatePath, bytes.NewReader(body))
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-GARM-Origin-Request-ID", req.RequestID)
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return empty, ErrOriginCapabilityUnsupported
	case http.StatusConflict:
		return empty, ErrOriginConflict
	case http.StatusOK, http.StatusCreated:
	default:
		return empty, ErrOriginAmbiguous
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, repositoryOriginMaxBody+1))
	if err != nil || len(raw) == 0 || len(raw) > repositoryOriginMaxBody {
		return empty, ErrOriginAmbiguous
	}
	var ack RepositoryOriginAck
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&ack) != nil || dec.Decode(new(any)) != io.EOF || !ack.Matches(req) {
		return empty, ErrOriginAmbiguous
	}
	return ack, nil
}

// ReadOriginReceipt performs strictly read-only recovery lookup by original
// request ID and payload digest. It never searches by slug or adopts another row.
func (c *RepositoryOriginClient) ReadOriginReceipt(ctx context.Context, req RepositoryOriginRequest) (RepositoryOriginAck, error) {
	var empty RepositoryOriginAck
	if c == nil || ctx == nil || ctx.Err() != nil || !req.Valid() {
		return empty, ErrOriginAmbiguous
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+repositoryOriginReceiptPathPrefix+req.RequestID, nil)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return empty, ErrOriginCapabilityUnsupported
	}
	if resp.StatusCode != http.StatusOK {
		return empty, ErrOriginAmbiguous
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, repositoryOriginMaxBody+1))
	if err != nil || len(raw) == 0 || len(raw) > repositoryOriginMaxBody {
		return empty, ErrOriginAmbiguous
	}
	var ack RepositoryOriginAck
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&ack) != nil || dec.Decode(new(any)) != io.EOF || !ack.Matches(req) {
		return empty, ErrOriginAmbiguous
	}
	return ack, nil
}

// ReadExactRepository verifies the created repository by exact acknowledged
// GARM UUID and immutable GitHub + credential identity binding.
func (c *RepositoryOriginClient) ReadExactRepository(ctx context.Context, uuid string, req RepositoryOriginRequest) (RepositoryOriginAck, error) {
	var empty RepositoryOriginAck
	if c == nil || ctx == nil || ctx.Err() != nil || !validOriginUUID(uuid) || !req.Valid() {
		return empty, ErrOriginAmbiguous
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+repositoryOriginExactPathPrefix+uuid, nil)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return empty, ErrOriginAmbiguous
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, repositoryOriginMaxBody+1))
	if err != nil || len(raw) == 0 || len(raw) > repositoryOriginMaxBody {
		return empty, ErrOriginAmbiguous
	}
	var ack RepositoryOriginAck
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&ack) != nil || dec.Decode(new(any)) != io.EOF || ack.UUID != uuid || !ack.Matches(req) {
		return empty, ErrOriginAmbiguous
	}
	return ack, nil
}

// RepositoryRemovalRequest requests explicit removal of a GARM repository
// registration only (never deleting the GitHub repository). It requires a
// compatible garm-repository-origin/v1 server advertising repository_removal.
type RepositoryRemovalRequest struct {
	RequestID    string `json:"request_id"`
	RepositoryID string `json:"repository_id"`
	Reason       string `json:"reason"`
}

func (r RepositoryRemovalRequest) Valid() bool {
	return validOriginUUID(r.RequestID) && validOriginUUID(r.RepositoryID) &&
		strings.TrimSpace(r.Reason) != "" && len(r.Reason) <= 256
}

type RepositoryRemovalReceipt struct {
	Protocol                  string `json:"protocol"`
	RequestID                 string `json:"request_id"`
	RepositoryID              string `json:"repository_id"`
	Removed                   bool   `json:"removed"`
	GitHubRepositoryUntouched bool   `json:"github_repository_untouched"`
}

func (r RepositoryRemovalReceipt) Matches(req RepositoryRemovalRequest) bool {
	return r.Protocol == RepositoryOriginProtocol &&
		r.RequestID == req.RequestID &&
		r.RepositoryID == req.RepositoryID &&
		r.Removed && r.GitHubRepositoryUntouched
}

// RemoveRepositoryOrigin removes a GARM repository registration ONLY on a
// compatible garm-repository-origin/v1 endpoint advertising repository_removal.
// Stock GARM v0.2.2 fails closed with ErrOriginCapabilityUnsupported. Never
// falls back to stock DELETE /api/v1/repositories and never deletes GitHub repos.
func (c *RepositoryOriginClient) RemoveRepositoryOrigin(ctx context.Context, req RepositoryRemovalRequest) (RepositoryRemovalReceipt, error) {
	var empty RepositoryRemovalReceipt
	if c == nil || ctx == nil || ctx.Err() != nil || !req.Valid() {
		return empty, ErrOriginAmbiguous
	}
	caps, err := c.ProbeOriginCapabilities(ctx)
	if err != nil {
		return empty, err
	}
	if !caps.RepositoryRemoval {
		return empty, ErrOriginCapabilityUnsupported
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.endpoint+repositoryOriginExactPathPrefix+req.RepositoryID, nil)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	httpReq.Header.Set("X-Garm-Origin-Request-ID", req.RequestID)
	httpReq.Header.Set("X-Garm-Origin-Reason", req.Reason)
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return empty, ErrOriginAmbiguous
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return empty, ErrOriginCapabilityUnsupported
	case http.StatusConflict, http.StatusUnprocessableEntity:
		return empty, ErrOriginConflict
	case http.StatusOK:
	default:
		return empty, ErrOriginAmbiguous
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, repositoryOriginMaxBody+1))
	if err != nil || len(raw) == 0 || len(raw) > repositoryOriginMaxBody {
		return empty, ErrOriginAmbiguous
	}
	var receipt RepositoryRemovalReceipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&receipt) != nil || dec.Decode(new(any)) != io.EOF || !receipt.Matches(req) {
		return empty, ErrOriginAmbiguous
	}
	return receipt, nil
}
