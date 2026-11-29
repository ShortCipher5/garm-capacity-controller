package demandrepair

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// CIArtifactZIPMaxBytes is the maximum compressed ZIP size supported by
	// the separate reviewed test-report parser, not an extraction allowance.
	CIArtifactZIPMaxBytes = 2 << 20
	ciArtifactZIPBudget   = 20 * time.Second
	ciArtifactMaxLocation = 8 << 10
	ciArtifactMaxHosts    = 16
)

// CIArtifactZIPPin must come from separately reviewed evidence. The reader
// never derives these expectations from the received response, a job-provided
// manifest alone, or the GitHub artifact metadata digest.
type CIArtifactZIPPin struct {
	RepositoryID, ArtifactID, SizeInBytes int64
	SHA256                                [sha256.Size]byte
}

// CIArtifactZIPReader is an explicitly enrolled and bounded read-only
// transport. It never authenticates an attempt/job/shard as the producer;
// Actions artifact metadata is run-scoped. It does not provide ingestion,
// publication, persisted storage, or new permissions.
type CIArtifactZIPReader struct {
	source *CIHealthSource
	hosts  map[string]bool
	blob   *http.Client
	flight sync.Mutex
}

// NewCIArtifactZIPReader separates the credential-bearing GitHub API
// transport from the short-lived signed-URL transport. Download hosts are
// exact HTTPS DNS names on port 443 approved in private startup policy;
// no wildcards, caller-supplied targets, cookies, proxy or client TLS token.
func NewCIArtifactZIPReader(source *CIHealthSource, approvedDownloadHosts []string, roots *x509.CertPool) (*CIArtifactZIPReader, error) {
	if source == nil || source.client == nil || source.client.ciRate == nil || len(source.scope) == 0 || roots == nil ||
		len(approvedDownloadHosts) == 0 || len(approvedDownloadHosts) > ciArtifactMaxHosts {
		return nil, ErrObservation
	}
	api, err := url.Parse(source.client.base)
	if err != nil {
		return nil, ErrObservation
	}
	hosts := make(map[string]bool, len(approvedDownloadHosts))
	for _, host := range approvedDownloadHosts {
		if !ciArtifactDownloadHost(host) || host == strings.ToLower(api.Hostname()) ||
			host == strings.ToLower(source.scope[0].Host) || hosts[host] {
			return nil, ErrObservation
		}
		hosts[host] = true
	}
	// Build a fresh TLS config: even an authenticated API client that holds
	// client certificates or callbacks cannot pass them to a blob host.
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{RootCAs: roots.Clone(), MinVersion: tls.VersionTLS12},
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second,
		MaxResponseHeaderBytes: 32 << 10, DisableKeepAlives: true, DisableCompression: true,
	}
	blob := &http.Client{Transport: transport, Timeout: ciArtifactZIPBudget,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &CIArtifactZIPReader{source: source, hosts: hosts, blob: blob}, nil
}

func ciArtifactDownloadHost(host string) bool {
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range []byte(label) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.IndexAny(last, "abcdefghijklmnopqrstuvwxyz") >= 0 &&
		last != "localhost" && last != "local" && last != "internal"
}

// The one documented GitHub API redirect is explicitly consumed as data.
// Ignore archive_download_url in metadata; never redirect the API client.
func (r *CIArtifactZIPReader) downloadURL(header http.Header) (*url.URL, bool) {
	locations := header.Values("Location")
	if len(locations) != 1 || len(locations[0]) == 0 || len(locations[0]) > ciArtifactMaxLocation ||
		strings.ContainsAny(locations[0], "\\# \t\r\n") {
		return nil, false
	}
	u, err := url.Parse(locations[0])
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
		u.Host != u.Hostname() || !r.hosts[u.Host] || !strings.HasPrefix(u.Path, "/") {
		return nil, false
	}
	return u, true
}

// ReadZIP checks the immutable repository and numeric artifact/run IDs
// against the current enrolled attempt and the exact authenticated metadata
// before and after the download. This does not assert that GitHub assigned
// the artifact to that attempt or a particular job. Only the compressed
// bytes are returned; no URL, redirects, credentials or error bodies escape.
// No work may begin or continue with an expired/mismatched attempt.
func (r *CIArtifactZIPReader) ReadZIP(ctx context.Context, a CIAttempt, pin CIArtifactZIPPin) ([]byte, error) {
	if r == nil || r.source == nil || ctx == nil || ctx.Err() != nil ||
		pin.RepositoryID <= 0 || pin.ArtifactID <= 0 || pin.SizeInBytes <= 0 || pin.SizeInBytes > CIArtifactZIPMaxBytes ||
		pin.SHA256 == ([sha256.Size]byte{}) || !r.flight.TryLock() {
		return nil, ErrObservation
	}
	defer r.flight.Unlock()
	scope, ok := r.source.enrolled(ctx, a.repository.GarmID)
	start := ciArtifactNow()
	if !ok || a.source != r.source || a.repository != scope || scope.GitHubID != pin.RepositoryID ||
		a.run.RunID <= 0 || a.run.Attempt <= 0 || !ciArtifactLease(a, start) {
		return nil, ErrObservation
	}
	deadline := start.monotonic.Add(ciArtifactZIPBudget)
	if lease := a.minted.Add(ciAttemptLifetime); lease.Before(deadline) {
		deadline = lease
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	active := func() bool {
		now := ciArtifactNow()
		return ctx.Err() == nil && now.notBefore(start) && ciArtifactLease(a, now)
	}
	path := ciRoot(scope) + "/actions/artifacts/" + strconv.FormatInt(pin.ArtifactID, 10)
	currentMetadata := func() (CIArtifactMetadata, bool) {
		var wire ciArtifactWire
		if !active() || r.source.client.get(ctx, path, nil, &wire) != nil || wire.ID != pin.ArtifactID || !active() {
			return CIArtifactMetadata{}, false
		}
		now := ciArtifactNow()
		row, ok := wire.validate(pin.RepositoryID, a.run.RunID, now.wall)
		return row, ok && row.Availability == CIArtifactListedUnexpired &&
			(!row.SizeKnown || row.SizeInBytes == pin.SizeInBytes) &&
			(!row.AdvertisedSHA256Known || row.AdvertisedSHA256 == pin.SHA256)
	}
	before, ok := currentMetadata()
	if !ok {
		return nil, ErrObservation
	}
	var location *url.URL
	err := r.source.client.readGET(ctx, path+"/zip", nil, func(res *http.Response) error {
		if res.StatusCode != http.StatusFound || !active() {
			return ErrObservation
		}
		var ok bool
		location, ok = r.downloadURL(res.Header)
		if !ok {
			return ErrObservation
		}
		return nil
	})
	if err != nil || !active() {
		return nil, ErrObservation
	}
	raw, err := r.readBlob(ctx, location, pin)
	if err != nil {
		return nil, ErrObservation
	}
	after, ok := currentMetadata()
	if !ok || after != before || !active() {
		return nil, ErrObservation
	}
	return raw, nil
}

func (r *CIArtifactZIPReader) readBlob(ctx context.Context, location *url.URL, pin CIArtifactZIPPin) ([]byte, error) {
	// Create a new request rather than copying the authenticated one. Even
	// the signed Location is never sent as a Referer or followed further.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil, ErrObservation
	}
	request.Header.Set("Accept", "application/zip")
	response, err := r.blob.Do(request)
	if err != nil {
		return nil, ErrObservation
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Uncompressed ||
		len(response.Header.Values("Content-Encoding")) != 0 ||
		len(response.Header.Values("Content-Range")) != 0 ||
		response.ContentLength != -1 && response.ContentLength != pin.SizeInBytes {
		return nil, ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, pin.SizeInBytes+1))
	if err != nil || int64(len(raw)) != pin.SizeInBytes || ctx.Err() != nil ||
		sha256.Sum256(raw) != pin.SHA256 ||
		!(bytes.HasPrefix(raw, []byte("PK\x03\x04")) || bytes.HasPrefix(raw, []byte("PK\x05\x06"))) {
		return nil, ErrObservation
	}
	return raw, nil
}
