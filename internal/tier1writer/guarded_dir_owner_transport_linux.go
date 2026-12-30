//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	dirOwnerStockPath   = "/v1/native/dir/stock-registration"
	dirOwnerPreparePath = "/v1/native/dir/prepare"
	dirOwnerCreatePath  = "/v1/native/dir/create"
	dirOwnerObservePath = "/v1/native/dir/observe"
	dirOwnerRetirePath  = "/v1/native/dir/retire"
	dirOwnerMaxBody     = 2 << 20
)

type dirOwnerCreateRequest struct {
	Generation uint64                       `json:"generation"`
	Allocation nativeidentity.DirAllocation `json:"allocation"`
	Plan       admission.ExecutionPlan      `json:"plan"`
	Bootstrap  string                       `json:"bootstrap"`
}

type guardedDirStockRegistrar interface {
	RegisterStock(context.Context, nativeidentity.DirStockRegistration) error
}

type guardedDirOriginalObserver interface {
	Observe(context.Context, nativeidentity.DirIncarnation) error
}

type guardedDirOriginalRetirer interface {
	Retire(context.Context, uint64, nativeidentity.DirIncarnation) error
}

type dirOwnerRetireRequest struct {
	Generation uint64                        `json:"generation"`
	Original   nativeidentity.DirIncarnation `json:"original"`
}

type guardedDirOwnerClient struct {
	url  string
	http *http.Client
}

// ValidateGuardedDirOwnerTransport checks the static transport without
// resolving the owner leaf from the active ledger.
func ValidateGuardedDirOwnerTransport(endpoint string, trust *tls.Config) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.ForceQuery || trust == nil || trust.RootCAs == nil ||
		trust.InsecureSkipVerify || len(trust.Certificates) != 1 {
		return ErrUnavailable
	}
	return nil
}

func NewGuardedDirOwnerClient(endpoint, leaf string, trust *tls.Config) (GuardedDirProviderOwner, error) {
	if !isHexLen(leaf, 32) || ValidateGuardedDirOwnerTransport(endpoint, trust) != nil {
		return nil, ErrUnavailable
	}
	t := &tls.Config{RootCAs: trust.RootCAs.Clone(), Certificates: append([]tls.Certificate(nil), trust.Certificates...),
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		VerifyConnection: func(state tls.ConnectionState) error {
			if verifiedTLS13ChainLeaf(&state) == nil || !equalDigest(LeafFingerprint(state.PeerCertificates[0]), leaf) {
				return ErrUnauthorized
			}
			return nil
		}}
	transport := &http.Transport{TLSClientConfig: t, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, MaxResponseHeaderBytes: 8192}
	return &guardedDirOwnerClient{url: endpoint, http: &http.Client{Transport: transport, Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *guardedDirOwnerClient) call(ctx context.Context, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > dirOwnerMaxBody {
		return ErrUnavailable
	}
	defer clear(raw)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+path, bytes.NewReader(raw))
	if err != nil {
		return ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" {
		return ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(body) > 65536 || json.Unmarshal(body, out) != nil {
		return ErrUnavailable
	}
	return nil
}

func (c *guardedDirOwnerClient) RegisterStock(ctx context.Context, request nativeidentity.DirStockRegistration) error {
	return c.call(ctx, dirOwnerStockPath, request, new(struct{}))
}

func (c *guardedDirOwnerClient) Prepare(ctx context.Context, a nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	var out dircustody.LeaseRequest
	err := c.call(ctx, dirOwnerPreparePath, a, &out)
	return out, err
}

func (c *guardedDirOwnerClient) Create(ctx context.Context, g uint64, a nativeidentity.DirAllocation, p admission.ExecutionPlan, boot string) (nativeidentity.DirIncarnation, error) {
	var out nativeidentity.DirIncarnation
	err := c.call(ctx, dirOwnerCreatePath, dirOwnerCreateRequest{g, a, p, boot}, &out)
	return out, err
}

func (c *guardedDirOwnerClient) Observe(ctx context.Context, original nativeidentity.DirIncarnation) error {
	return c.call(ctx, dirOwnerObservePath, original, new(struct{}))
}

func (c *guardedDirOwnerClient) Retire(ctx context.Context, generation uint64, original nativeidentity.DirIncarnation) error {
	return c.call(ctx, dirOwnerRetirePath, dirOwnerRetireRequest{generation, original}, new(struct{}))
}

// GuardedDirOwnerHandler mounts operation-scoped routes behind the
// owner's TLS listener. The writer leaf is separate from the owner's client
// credential used for ledger claims.
func GuardedDirOwnerHandler(base http.Handler, owner GuardedDirProviderOwner, writerLeaf string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case dirOwnerStockPath, dirOwnerPreparePath, dirOwnerCreatePath, dirOwnerObservePath, dirOwnerRetirePath, dirOwnerCountersPath:
		default:
			if base != nil {
				base.ServeHTTP(w, r)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		peer := verifiedTLS13ChainLeaf(r.TLS)
		if owner == nil || !isHexLen(writerLeaf, 32) || peer == nil || !equalDigest(LeafFingerprint(peer), writerLeaf) ||
			r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.RawPath != "" ||
			r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, dirOwnerMaxBody)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		decode := func(out any) bool { return decoder.Decode(out) == nil && decoder.Decode(new(any)) == io.EOF }
		var value any
		var err error
		switch r.URL.Path {
		case dirOwnerStockPath:
			var requested nativeidentity.DirStockRegistration
			registrar, ok := owner.(guardedDirStockRegistrar)
			if !ok || !decode(&requested) || !requested.Valid() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			err, value = registrar.RegisterStock(r.Context(), requested), struct{}{}
		case dirOwnerPreparePath:
			var a nativeidentity.DirAllocation
			if !decode(&a) || !a.Staged() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			value, err = owner.Prepare(r.Context(), a)
		case dirOwnerCreatePath:
			var in dirOwnerCreateRequest
			if !decode(&in) || !in.Allocation.Staged() || in.Generation == 0 || in.Bootstrap == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			value, err = owner.Create(r.Context(), in.Generation, in.Allocation, in.Plan, in.Bootstrap)
		case dirOwnerObservePath:
			var original nativeidentity.DirIncarnation
			observer, ok := owner.(guardedDirOriginalObserver)
			if !ok || !decode(&original) || !original.Valid() {
				w.WriteHeader(http.StatusConflict)
				return
			}
			err, value = observer.Observe(r.Context(), original), struct{}{}
		case dirOwnerCountersPath:
			var original nativeidentity.DirIncarnation
			reader, ok := owner.(dirCounterReader)
			if !ok || !decode(&original) || !original.Valid() {
				w.WriteHeader(http.StatusConflict)
				return
			}
			value, err = reader.AllocationCounters(r.Context(), original)
		case dirOwnerRetirePath:
			var in dirOwnerRetireRequest
			retirer, ok := owner.(guardedDirOriginalRetirer)
			if !ok || !decode(&in) || in.Generation == 0 || !in.Original.Valid() {
				w.WriteHeader(http.StatusConflict)
				return
			}
			err, value = retirer.Retire(r.Context(), in.Generation, in.Original), struct{}{}
		}
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, value)
	})
}
