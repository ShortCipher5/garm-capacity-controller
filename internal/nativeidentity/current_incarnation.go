package nativeidentity

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CurrentIncarnationRecord is the challenge-bound live physical observation for
// one execution permit served by the pinned owner before DELETE. It is derived
// exclusively from fresh live Incus, ZFS, and held kernel-fd checks, never
// copied from controller input or resolved by runner name alone.
type CurrentIncarnationRecord struct {
	PermitID          string `json:"permit_id"`
	DomainID          string `json:"domain_id"`
	PolicyDigest      string `json:"policy_digest"`
	OwnerIncarnation  string `json:"owner_incarnation"`
	OwnerScopeSHA256  string `json:"owner_scope_sha256"`
	NativeName        string `json:"native_name"`
	CreateOperationID string `json:"create_operation_id"`
	StartOperationID  string `json:"start_operation_id"`
	ResourceID        string `json:"resource_id"`
	Generation        string `json:"generation"`
	StorageBackend    string `json:"storage_backend"`
	Dataset           string `json:"dataset"`
	DatasetGUID       string `json:"dataset_guid"`
	PIDNamespaceInode uint64 `json:"pid_namespace_inode"`
	CgroupInode       uint64 `json:"cgroup_inode"`
	ContainerState    string `json:"container_state"`
	Challenge         string `json:"challenge"`
}

type CurrentIncarnationObservation struct {
	record     CurrentIncarnationRecord
	serverLeaf string
	at         time.Time
	valid      bool
}

func (o CurrentIncarnationObservation) Valid() bool { return o.valid && !o.at.IsZero() }
func (o CurrentIncarnationObservation) Record() CurrentIncarnationRecord {
	if !o.Valid() {
		return CurrentIncarnationRecord{}
	}
	return o.record
}
func (o CurrentIncarnationObservation) ObservedAt() time.Time   { return o.at }
func (o CurrentIncarnationObservation) OwnerServerLeaf() string { return o.serverLeaf }

func (r CurrentIncarnationRecord) Valid() bool {
	zero64 := strings.Repeat("0", 64)
	guid, err := strconv.ParseUint(r.DatasetGUID, 10, 64)
	return err == nil && guid > 0 && strconv.FormatUint(guid, 10) == r.DatasetGUID &&
		validPermit(r.PermitID) && validHash(r.DomainID) && validHash(r.PolicyDigest) &&
		validHash(r.OwnerIncarnation) && r.OwnerIncarnation != zero64 &&
		validHash(r.OwnerScopeSHA256) && r.OwnerScopeSHA256 != zero64 &&
		validName(r.NativeName) &&
		validOperationID(r.CreateOperationID) && validOperationID(r.StartOperationID) && r.CreateOperationID != r.StartOperationID &&
		validOperationID(r.ResourceID) && r.ResourceID != "00000000-0000-0000-0000-000000000000" &&
		validOperationID(r.Generation) && r.Generation != "00000000-0000-0000-0000-000000000000" &&
		r.StorageBackend == "zfs" && validName(r.Dataset) && len(r.Dataset) <= 240 &&
		r.PIDNamespaceInode > 0 && r.CgroupInode > 0 &&
		(r.ContainerState == "running" || r.ContainerState == "stopped_exited") &&
		validHash(r.Challenge) && r.Challenge != zero64
}

var currentIncarnationFields = []string{
	"permit_id", "domain_id", "policy_digest",
	"owner_incarnation", "owner_scope_sha256", "native_name",
	"create_operation_id", "start_operation_id",
	"resource_id", "generation", "storage_backend", "dataset", "dataset_guid",
	"pid_namespace_inode", "cgroup_inode", "container_state", "challenge",
}

// ObserveCurrentIncarnation performs a challenge-bound TLS 1.3 read of the live
// physical runner incarnation for permitID from the pinned owner.
func ObserveCurrentIncarnation(ctx context.Context, c Configuration, permitID string) (CurrentIncarnationObservation, error) {
	if ctx == nil || ctx.Err() != nil || !validPermit(permitID) ||
		!validHash(c.DomainID) || !validHash(c.PolicyDigest) ||
		!validHash(c.OwnerServerLeaf) || !validHash(c.OwnerClientLeaf) ||
		c.OwnerServerLeaf == c.OwnerClientLeaf ||
		!validHash(c.ExpectedOwnerEpoch) || !validHash(c.ExpectedOwnerScope) ||
		c.TLS == nil || c.TLS.RootCAs == nil || len(c.TLS.Certificates) != 1 || len(c.TLS.Certificates[0].Certificate) == 0 {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	if _, err := Observe(ctx, c); err != nil {
		return CurrentIncarnationObservation{}, err
	}
	var rawChallenge [32]byte
	if _, err := rand.Read(rawChallenge[:]); err != nil || rawChallenge == ([32]byte{}) {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	challengeHex := hex.EncodeToString(rawChallenge[:])

	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	u.Path = "/v1/native/executions/" + permitID + "/current-incarnation"

	cfg := c.TLS.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.KeyLogWriter = nil
	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if s.Version < tls.VersionTLS13 || len(s.PeerCertificates) == 0 || len(s.VerifiedChains) == 0 || Fingerprint(s.PeerCertificates[0].Raw) != c.OwnerServerLeaf {
			return ErrObservation
		}
		if previous != nil {
			return previous(s)
		}
		return nil
	}
	transport := &http.Transport{
		TLSClientConfig:        cfg,
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 16384,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrObservation },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	applyExpectedOwnerHeaders(request, c)
	request.Header.Set(OwnerEpochChallengeHeader, challengeHex)
	at := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || !verifyExpectedOwnerHeaders(response, c) {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(data) > 16384 {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	var r CurrentIncarnationRecord
	if strictEvidence(data, &r, currentIncarnationFields) != nil || !r.Valid() ||
		r.PermitID != permitID || r.DomainID != c.DomainID || r.PolicyDigest != c.PolicyDigest ||
		r.OwnerIncarnation != c.ExpectedOwnerEpoch || r.OwnerScopeSHA256 != c.ExpectedOwnerScope ||
		r.Challenge != challengeHex {
		return CurrentIncarnationObservation{}, ErrObservation
	}
	return CurrentIncarnationObservation{record: r, serverLeaf: c.OwnerServerLeaf, at: at, valid: true}, nil
}
