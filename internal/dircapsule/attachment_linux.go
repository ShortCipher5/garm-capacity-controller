//go:build linux

package dircapsule

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const attachmentPath = "/v1/dir-capsule/attachment"
const settlementPath = "/v1/dir-capsule/local-settlement"
const registrationPath = "/v1/dir-capsule/stock-registration"

type OwnerListener struct {
	Listen         string
	TLS            *tls.Config
	OwnerSPKI      string
	SettlementSPKI string
}

func loopbackAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback() && port != "" && port != "0"
}

func validPeer(state tls.ConnectionState, pin string) bool {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return false
	}
	sum := sha256.Sum256(state.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]) == pin
}

func ownerTLS(conf *tls.Config, peer string) (*tls.Config, bool) {
	if conf == nil || conf.RootCAs == nil || !digest(peer) || !digest(dirintake.TLSServerPin(conf)) ||
		dirintake.TLSServerPin(conf) == peer || conf.InsecureSkipVerify {
		return nil, false
	}
	out := &tls.Config{Certificates: conf.Certificates, RootCAs: conf.RootCAs.Clone(),
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if !validPeer(state, peer) {
				return ErrAttachment
			}
			return nil
		}}
	return out, true
}

func (in OwnerListener) server(a string, read func(context.Context) (nativeapi.DirCapsuleAttachment, error),
	register func(context.Context, nativeidentity.DirStockRegistration) error,
	settlement func(context.Context, nativeidentity.DirPreStart) (string, error)) (*http.Server, error) {
	trust, ok := ownerTLS(in.TLS, in.OwnerSPKI)
	if !ok || !loopbackAddress(in.Listen) || !digest(a) || read == nil {
		return nil, ErrAttachment
	}
	if settlement != nil {
		if !digest(in.SettlementSPKI) || in.SettlementSPKI == in.OwnerSPKI || in.SettlementSPKI == dirintake.TLSServerPin(in.TLS) {
			return nil, ErrAttachment
		}
		trust.VerifyConnection = func(state tls.ConnectionState) error {
			if !validPeer(state, in.OwnerSPKI) && !validPeer(state, in.SettlementSPKI) {
				return ErrAttachment
			}
			return nil
		}
	}
	trust.ClientCAs, trust.ClientAuth = trust.RootCAs, tls.RequireAndVerifyClientCert
	s := &http.Server{Addr: in.Listen, TLSConfig: trust, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 2048}
	s.SetKeepAlivesEnabled(false)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := in.OwnerSPKI
		if r.URL.Path == settlementPath {
			role = in.SettlementSPKI
		}
		if r.TLS == nil || role == "" || !validPeer(*r.TLS, role) || r.Method != http.MethodPost || r.URL.RequestURI() != r.URL.Path {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil || len(body) > 4096 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case settlementPath:
			var pre nativeidentity.DirPreStart
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			if settlement == nil || d.Decode(&pre) != nil || d.Decode(new(any)) != io.EOF ||
				!pre.Valid() || pre.Allocation.Digest() != a {
				w.WriteHeader(http.StatusConflict)
				return
			}
			sum, err := settlement(r.Context(), pre)
			if err != nil || !digest(sum) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, sum)
			return
		case registrationPath:
			var requested nativeidentity.DirStockRegistration
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			if register == nil || d.Decode(&requested) != nil || d.Decode(new(any)) != io.EOF ||
				!requested.Valid() || requested.AllocationSHA256 != a || register(r.Context(), requested) != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case attachmentPath:
			if string(body) != a {
				w.WriteHeader(http.StatusConflict)
				return
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		value, err := read(r.Context())
		if err != nil || value.AllocationSHA256 != a {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(value)
	})
	return s, nil
}

type AttachmentClient struct {
	endpoint string
	client   *http.Client
}

func NewAttachmentClient(endpoint, spki string, config *tls.Config) (*AttachmentClient, error) {
	u, err := url.Parse(endpoint)
	trust, ok := ownerTLS(config, spki)
	if err != nil || !ok || u.Scheme != "https" || !loopbackAddress(u.Host) || u.User != nil || u.String() != "https://"+u.Host {
		return nil, ErrAttachment
	}
	trust.ServerName = u.Hostname()
	t := &http.Transport{TLSClientConfig: trust, DisableKeepAlives: true}
	return &AttachmentClient{endpoint, &http.Client{Transport: t, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrAttachment }}}, nil
}

func (c *AttachmentClient) Close() { c.client.CloseIdleConnections() }

func (c *AttachmentClient) Read(ctx context.Context, allocation string) (nativeapi.DirCapsuleAttachment, error) {
	var out nativeapi.DirCapsuleAttachment
	if !digest(allocation) {
		return out, ErrAttachment
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+attachmentPath, strings.NewReader(allocation))
	if err != nil {
		return out, ErrAttachment
	}
	reply, err := c.client.Do(req)
	if err != nil {
		return out, ErrAttachment
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.Header.Get("Content-Type") != "application/json" {
		return out, ErrAttachment
	}
	raw, err := io.ReadAll(io.LimitReader(reply.Body, 4097))
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err != nil || len(raw) > 4096 || d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.AllocationSHA256 != allocation {
		return nativeapi.DirCapsuleAttachment{}, ErrAttachment
	}
	return out, nil
}

func executableUID(f *os.File) (uint32, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, ErrAttachment
	}
	return st.Uid, nil
}

func (c *AttachmentClient) Register(ctx context.Context, in nativeidentity.DirStockRegistration) error {
	if !in.Valid() {
		return ErrAttachment
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return ErrAttachment
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+registrationPath, bytes.NewReader(raw))
	if err != nil {
		return ErrAttachment
	}
	req.GetBody = nil
	reply, err := c.client.Do(req)
	if err != nil {
		return ErrAttachment
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent {
		return ErrAttachment
	}
	return nil
}

func (c *AttachmentClient) ReadSettlement(ctx context.Context, pre nativeidentity.DirPreStart) (string, error) {
	if !pre.Valid() || pre.Allocation.StorageLayout != nativeidentity.DirCapsuleLayout {
		return "", ErrAttachment
	}
	raw, err := json.Marshal(pre)
	if err != nil {
		return "", ErrAttachment
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+settlementPath, bytes.NewReader(raw))
	if err != nil {
		return "", ErrAttachment
	}
	reply, err := c.client.Do(req)
	if err != nil {
		return "", ErrAttachment
	}
	defer reply.Body.Close()
	sum, err := io.ReadAll(io.LimitReader(reply.Body, 65))
	if err != nil || reply.StatusCode != http.StatusOK || !digest(string(sum)) {
		return "", ErrAttachment
	}
	return string(sum), nil
}
