//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// ClientConfig pins the exact writer server endpoint, server leaf fingerprint,
// and expected active lineage ID for one role-separated caller.
type ClientConfig struct {
	Endpoint              string `json:"endpoint"`
	RelayTLSServerName    string `json:"relay_tls_server_name,omitempty"`
	ServerLeafFingerprint string `json:"server_leaf_fingerprint"`
	ExpectedLineageID     string `json:"expected_lineage_id,omitempty"`
	ExpectedGeneration    uint64 `json:"expected_generation,omitempty"`
}

// ValidateRelayTLSName permits a separately enrolled private TLS identity only
// for the managed writer relay. The transport URL still pins the exact private
// relay, and TLS verifies the separately configured name, CA and leaf. Direct
// clients retain the original URL-hostname verification when the field is blank.
func (cfg ClientConfig) ValidateRelayTLSName() error {
	if cfg.RelayTLSServerName == "" {
		return nil
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || cfg.Endpoint != "https://"+u.Host {
		return ErrUnavailable
	}
	peer, err := netip.ParseAddrPort(u.Host)
	name, nameErr := netip.ParseAddr(cfg.RelayTLSServerName)
	if err != nil || nameErr != nil || peer.String() != u.Host || name.String() != cfg.RelayTLSServerName ||
		!peer.Addr().Is4() || !peer.Addr().IsPrivate() || peer.Port() != 19440 ||
		!name.Is4() || !name.IsPrivate() || name == peer.Addr() ||
		cfg.ExpectedGeneration == 0 || !isHexLen(cfg.ExpectedLineageID, 32) || !isHexLen(cfg.ServerLeafFingerprint, 32) {
		return ErrUnavailable
	}
	return nil
}

// Client is a role-separated mTLS 1.3 RPC client to the Tier 1 writer service.
type Client struct {
	endpoint   string
	serverFP   string
	lineage    string
	generation uint64
	http       *http.Client
}

// NewClient constructs a strict TLS 1.3 mTLS client pinned to the exact writer
// server leaf certificate fingerprint.
func NewClient(cfg ClientConfig, tlsCfg *tls.Config) (*Client, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || cfg.ValidateRelayTLSName() != nil ||
		len(cfg.ServerLeafFingerprint) != 64 || tlsCfg == nil || tlsCfg.InsecureSkipVerify ||
		tlsCfg.RootCAs == nil || len(tlsCfg.Certificates) != 1 ||
		((cfg.ExpectedGeneration != 0 || cfg.ExpectedLineageID != "") && !isHexLen(cfg.ExpectedLineageID, 32)) {
		return nil, ErrUnavailable
	}
	pinnedFP := cfg.ServerLeafFingerprint
	frozen := &tls.Config{
		RootCAs:                tlsCfg.RootCAs.Clone(),
		ServerName:             cfg.RelayTLSServerName,
		Certificates:           []tls.Certificate{tlsCfg.Certificates[0]},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			// VerifyConnection runs before the TLS handshake is complete.
			leaf := verifiedTLS13ChainLeaf(&cs)
			if leaf == nil || !equalDigest(LeafFingerprint(leaf), pinnedFP) {
				return ErrUnauthorized
			}
			return nil
		},
	}
	tr := &http.Transport{
		TLSClientConfig:        frozen,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: 8192,
	}
	return &Client{
		endpoint:   strings.TrimRight(cfg.Endpoint, "/"),
		serverFP:   pinnedFP,
		lineage:    cfg.ExpectedLineageID,
		generation: cfg.ExpectedGeneration,
		http: &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) matchesGeneration(generation uint64) bool {
	return c.generation == 0 || c.generation == generation
}

func (c *Client) addLineagePin(req *http.Request) {
	if c.lineage != "" {
		req.Header.Set(expectedWriterLineageHeader, c.lineage)
	}
}

// Close closes idle transport connections.
func (c *Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *Client) doJSON(ctx context.Context, method, route string, in, out any) error {
	if c == nil || c.http == nil || ctx == nil {
		return ErrUnavailable
	}
	if mutation, ok := in.(interface{ writerGeneration() uint64 }); ok && !c.matchesGeneration(mutation.writerGeneration()) {
		return ErrConflict
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+route, body)
	if err != nil {
		return ErrUnavailable
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	c.addLineagePin(req)
	resp, err := c.http.Do(req)
	if err != nil {
		if route == RouteGatewayCreate {
			return errGatewayCreateTransport
		}
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if leaf := verifiedPeerLeaf(resp.TLS); leaf == nil || !equalDigest(LeafFingerprint(leaf), c.serverFP) {
		return ErrUnauthorized
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		if route == RouteGatewayCreate {
			return errGatewayCreateTransport
		}
		return ErrUnavailable
	}
	if resp.StatusCode != http.StatusOK {
		var errEnv errorEnvelope
		_ = json.Unmarshal(raw, &errEnv)
		if route == RouteGatewayCreate && errEnv.Code == gatewayCreateRecoveryRequired &&
			(resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusServiceUnavailable) {
			return errGatewayCreateRecoveryRequired
		}
		if route == RouteGatewayCreate && resp.StatusCode == http.StatusConflict && errEnv.Code == guardedDirPreAdmissionRetry {
			return errGuardedDirPreAdmissionRetry
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return ErrUnauthorized
		case http.StatusForbidden:
			return ErrForbidden
		case http.StatusNotFound:
			return ErrNotFound
		case http.StatusUnprocessableEntity:
			return ErrDenied
		case http.StatusConflict:
			switch errEnv.Code {
			case "legacy_lane_reconciliation_required":
				return admission.ErrDirLaneUpgradeRequired
			case successorAdmissionCode:
				if route == RouteGuardedDirLaneReserve {
					return ErrSuccessorAdmissionRequired
				}
				return ErrConflict
			case "lane_plan_changed":
				return admission.ErrBrokerConflict
			case "capacity_held":
				return admission.ErrDirLaneCapacityHeld
			case "grants_paused":
				return ErrGrantsPaused
			case "unresolved_handover":
				return ErrUnresolvedHandover
			case "fenced_or_inactive":
				return ErrFenced
			default:
				return ErrConflict
			}
		default:
			return ErrUnavailable
		}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// StatusReport adds an installed custody result to the ordinary writer status.
// Missing readiness is false, including for model-only and older servers.
type StatusReport struct {
	admission.Tier1ActiveStatusReport
	RetirementCustodyReady bool `json:"retirement_custody_ready,omitempty"`
	LaneReplenishmentReady bool `json:"lane_replenishment_ready,omitempty"`
}

func (c *Client) Status(ctx context.Context) (admission.Tier1ActiveStatusReport, error) {
	out, err := c.InstalledStatus(ctx)
	return out.Tier1ActiveStatusReport, err
}

// InstalledStatus reads the authenticated writer status, with the installed
// custody result used by the gateway and allocator before routing work.
func (c *Client) InstalledStatus(ctx context.Context) (StatusReport, error) {
	var out StatusReport
	if err := c.doJSON(ctx, http.MethodGet, RouteStatus, nil, &out); err != nil {
		return StatusReport{}, err
	}
	if (c.lineage != "" && out.LineageID != c.lineage) || !c.matchesGeneration(out.Generation) {
		return StatusReport{}, ErrConflict
	}
	return out, nil
}

func (c *Client) ReadPlanningState(ctx context.Context) (PlanningStateResponse, error) {
	var out PlanningStateResponse
	if err := c.doJSON(ctx, http.MethodGet, RoutePlanningState, nil, &out); err != nil {
		return PlanningStateResponse{}, err
	}
	if !c.matchesGeneration(out.Generation) {
		return PlanningStateResponse{}, ErrConflict
	}
	return out, nil
}

func (c *Client) ReadGrantState(ctx context.Context) (GrantStateResponse, error) {
	var out GrantStateResponse
	err := c.doJSON(ctx, http.MethodGet, RouteGrantState, nil, &out)
	return out, err
}

func (c *Client) IssueGrants(ctx context.Context, opID string, generation uint64, batch admission.BrokerGrantBatch, expectedOwnerEpochs ...map[string]string) (IssueGrantsResponse, error) {
	var epochs map[string]string
	if len(expectedOwnerEpochs) == 1 {
		epochs = expectedOwnerEpochs[0]
	}
	var out IssueGrantsResponse
	err := c.doJSON(ctx, http.MethodPost, RouteIssueGrants, IssueGrantsRequest{
		MutationHeader:      MutationHeader{OperationID: opID, Generation: generation},
		Batch:               batch,
		ExpectedOwnerEpochs: epochs,
	}, &out)
	return out, err
}

func (c *Client) RetireGrant(ctx context.Context, opID string, generation uint64, grantID string, expire, requireSuperseded bool) (RetireGrantResponse, error) {
	var out RetireGrantResponse
	err := c.doJSON(ctx, http.MethodPost, RouteRetireGrant, RetireGrantRequest{
		MutationHeader:    MutationHeader{OperationID: opID, Generation: generation},
		GrantID:           grantID,
		Expire:            expire,
		RequireSuperseded: requireSuperseded,
	}, &out)
	return out, err
}

func (c *Client) ObserveSharedCapDenial(ctx context.Context, req ObserveCapDenialRequest) (ObserveCapDenialResponse, error) {
	var out ObserveCapDenialResponse
	err := c.doJSON(ctx, http.MethodPost, RouteObserveCapDenial, req, &out)
	return out, err
}

func (c *Client) AdmitStockPlacement(ctx context.Context, opID string, generation uint64, placement admission.PlacementRequest, authority admission.StockProviderAuthority, commandDigest string) (StockAdmitResponse, error) {
	var out StockAdmitResponse
	err := c.doJSON(ctx, http.MethodPost, RouteStockAdmit, StockAdmitRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		Placement:      placement,
		Authority:      authority,
		CommandDigest:  commandDigest,
	}, &out)
	return out, err
}

func (c *Client) SetGrantsPaused(ctx context.Context, opID string, generation uint64, paused bool) (OperatorAuthorityResponse, error) {
	route := RouteOperatorResume
	if paused {
		route = RouteOperatorPause
	}
	var out OperatorAuthorityResponse
	err := c.doJSON(ctx, http.MethodPost, route, OperatorPauseRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
	}, &out)
	return out, err
}

func (c *Client) FenceAuthority(ctx context.Context, opID string, generation uint64, reason string) (OperatorAuthorityResponse, error) {
	var out OperatorAuthorityResponse
	err := c.doJSON(ctx, http.MethodPost, RouteOperatorFence, OperatorFenceRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		Reason:         reason,
	}, &out)
	return out, err
}

func (c *Client) PrepareHandover(ctx context.Context, opID string, generation uint64, requestID, toAuthorityID string) (HandoverResponse, error) {
	var out HandoverResponse
	err := c.doJSON(ctx, http.MethodPost, RouteHandoverPrepare, HandoverPrepareRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		RequestID:      requestID,
		ToAuthorityID:  toAuthorityID,
	}, &out)
	return out, err
}

func (c *Client) CommitHandover(ctx context.Context, opID string, generation uint64, requestID string, nextGen uint64, toAuthorityID string) (HandoverResponse, error) {
	var out HandoverResponse
	err := c.doJSON(ctx, http.MethodPost, RouteHandoverCommit, HandoverCommitRequest{
		MutationHeader: MutationHeader{OperationID: opID, Generation: generation},
		RequestID:      requestID,
		NextGeneration: nextGen,
		ToAuthorityID:  toAuthorityID,
	}, &out)
	return out, err
}

// ClientLeafFingerprint extracts the SHA-256 leaf fingerprint from a TLS config's
// single client certificate.
func ClientLeafFingerprint(tlsCfg *tls.Config) string {
	if tlsCfg == nil || len(tlsCfg.Certificates) != 1 || len(tlsCfg.Certificates[0].Certificate) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		return ""
	}
	return LeafFingerprint(leaf)
}

func (c *Client) AcquireGatewaySuccessorExclusion(ctx context.Context, req admission.GatewaySuccessorExclusionRequest) (admission.GatewaySuccessorExclusion, error) {
	var out admission.GatewaySuccessorExclusion
	err := c.doJSON(ctx, http.MethodPost, RouteGatewaySuccessorExclusionAcquire, req, &out)
	return out, err
}
func (c *Client) ReleaseGatewaySuccessorExclusion(ctx context.Context, req GatewaySuccessorExclusionReleaseRequest) (admission.GatewaySuccessorExclusionReleaseRecord, error) {
	var out admission.GatewaySuccessorExclusionReleaseRecord
	err := c.doJSON(ctx, http.MethodPost, RouteGatewaySuccessorExclusionRelease, req, &out)
	return out, err
}
