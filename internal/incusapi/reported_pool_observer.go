package incusapi

import (
	"context"
	"crypto/tls"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxReportedPoolBody = 64 << 10

// ReportedPoolSpace contains the storage driver's raw usage counters. They do
// not describe allocatable bytes, a path's mount, or any runner allocation.
type ReportedPoolSpace struct {
	TotalBytes uint64
	UsedBytes  uint64
}

// ReportedPoolObserver can only GET one named pool from one enrolled native
// Incus listener. The server authorization policy must independently constrain
// its dedicated certificate to the read-only server.can_view_resources role.
type ReportedPoolObserver struct {
	endpoint url.URL
	pool     string
	http     *http.Client
}

// NewReportedPoolObserver requires a directly dialed literal IP with normal
// CA, hostname and exact SPKI verification. serverName, if supplied, is an
// explicit certificate DNS SAN and never changes the socket destination.
func NewReportedPoolObserver(endpoint, pool, serverKeyPin, serverName string, credentials *tls.Config) (*ReportedPoolObserver, error) {
	if !name(pool) || len(endpoint) > 256 || credentials == nil ||
		len(credentials.Certificates) != 1 || credentials.GetClientCertificate != nil ||
		serverKeyPin == strings.Repeat("0", 64) {
		return nil, ErrConfiguration
	}
	base, err := url.Parse(endpoint)
	if err != nil || base.RawPath != "" || base.ForceQuery || strings.Contains(endpoint, "#") {
		return nil, ErrConfiguration
	}
	if ip := net.ParseIP(base.Hostname()); ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, ErrConfiguration
	}
	if port := base.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if n == 0 || err != nil {
			return nil, ErrConfiguration
		}
	}
	trust, err := pinnedObserverTLS(serverKeyPin, credentials)
	if err != nil {
		return nil, err
	}
	// Reuse the hardened native TLS transport but not Client.request, which
	// adds a project and can expose other methods. No query or root discovery.
	client, err := newClient(endpoint, "default", trust, serverName)
	if err != nil {
		return nil, err
	}
	// This endpoint only returns one small resources envelope.
	client.pin.transport.initial.MaxResponseHeaderBytes = 16 << 10
	target := client.base
	target.Path = "/1.0/storage-pools/" + pool + "/resources"
	return &ReportedPoolObserver{endpoint: target, pool: pool, http: client.http}, nil
}

func (m *ReportedPoolObserver) Close()           { m.http.CloseIdleConnections() }
func (m *ReportedPoolObserver) PoolName() string { return m.pool }

func (m *ReportedPoolObserver) ReadReportedPoolSpace(ctx context.Context) (ReportedPoolSpace, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.endpoint.String(), nil)
	if err != nil {
		return ReportedPoolSpace{}, ErrConfiguration
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := m.http.Do(req)
	if err != nil {
		return ReportedPoolSpace{}, ErrTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ReportedPoolSpace{}, ErrTransport
	}
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if encoding := resp.Header.Get("Content-Encoding"); err != nil || typ != "application/json" ||
		(encoding != "" && !strings.EqualFold(encoding, "identity")) {
		return ReportedPoolSpace{}, ErrResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReportedPoolBody+1))
	if err != nil || len(body) > maxReportedPoolBody || ctx.Err() != nil {
		return ReportedPoolSpace{}, ErrResponse
	}
	data, err := parseReportedPoolSpace(body)
	if err != nil || ctx.Err() != nil {
		return ReportedPoolSpace{}, ErrResponse
	}
	return data, nil
}

func parseReportedPoolSpace(body []byte) (ReportedPoolSpace, error) {
	envelope, err := object(body)
	if err != nil {
		return ReportedPoolSpace{}, ErrResponse
	}
	kind, err := field[string](envelope, "type")
	if err != nil || kind != "sync" {
		return ReportedPoolSpace{}, ErrResponse
	}
	status, err := field[int](envelope, "status_code")
	if err != nil || status != http.StatusOK {
		return ReportedPoolSpace{}, ErrResponse
	}
	metadata, err := object(envelope["metadata"])
	if err != nil {
		return ReportedPoolSpace{}, ErrResponse
	}
	space, err := object(metadata["space"])
	if err != nil {
		return ReportedPoolSpace{}, ErrResponse
	}
	for key := range space {
		if key != "total" && key != "used" {
			return ReportedPoolSpace{}, ErrResponse
		}
	}
	total, err := field[uint64](space, "total")
	if err != nil || total == 0 {
		return ReportedPoolSpace{}, ErrResponse
	}
	// ResourcesStoragePoolSpace in Incus 7.0.2 omits used exactly when zero.
	// Explicit null, wrong types, negative values or duplicate keys never
	// count as zero. Do not derive either byte count from an inodes field.
	used := uint64(0)
	if _, present := space["used"]; present {
		used, err = field[uint64](space, "used")
		if err != nil || used > total {
			return ReportedPoolSpace{}, ErrResponse
		}
	}
	return ReportedPoolSpace{TotalBytes: total, UsedBytes: used}, nil
}
