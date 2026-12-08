//go:build linux

// Package pressureadviceclient reads one pinned, read-only installed observer.
package pressureadviceclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type Config struct {
	Endpoint   string               `json:"endpoint"`
	TLS        securefiles.TLSFiles `json:"tls"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TokenFile  string               `json:"token_file"`
	Host       string               `json:"host"`
	Epoch      uint64               `json:"epoch"`
	Roster     string               `json:"roster_sha256"`
}

var hostID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

func validPin(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && s == hex.EncodeToString(raw) && s != strings.Repeat("0", 64)
}

func Open(cfg Config) (func(context.Context) (observerview.PressureAdvice, error), func(), error) {
	bad := gatewayrpc.ErrConfiguration
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || !net.ParseIP(endpoint.Hostname()).IsLoopback() || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" ||
		cfg.TLS.Certificate != "" || cfg.TLS.Key != "" ||
		cfg.Epoch == 0 || !hostID.MatchString(cfg.Host) ||
		!validPin(cfg.Roster) || !validPin(cfg.ServerSPKI) {
		return nil, nil, bad
	}
	ca, err := securefiles.Read(cfg.TLS.CA, 1<<20)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, nil, bad
	}
	trust := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	pinned, err := securefiles.WithServerKeyPin(trust, cfg.ServerSPKI)
	if err != nil {
		return nil, nil, err
	}
	token, err := securefiles.Read(cfg.TokenFile, 256)
	if err != nil {
		return nil, nil, err
	}
	secret := strings.TrimSpace(string(token))
	clear(token)
	if !validPin(secret) {
		return nil, nil, bad
	}
	transport := &http.Transport{TLSClientConfig: pinned, DisableKeepAlives: true, ResponseHeaderTimeout: 4 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(ctx context.Context) (observerview.PressureAdvice, error) {
		var empty observerview.PressureAdvice
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String()+observerview.PressureAdvisoryPath, nil)
		if err != nil {
			return empty, bad
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		response, err := client.Do(req)
		if err != nil {
			return empty, err
		}
		defer response.Body.Close()
		const limit = 16 << 10 // up to 128 scoped pool revisions
		raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
		if err != nil || len(raw) > limit || response.StatusCode != http.StatusOK {
			return empty, bad
		}
		var advice observerview.PressureAdvice
		if gatewayrpc.Decode(bytes.NewReader(raw), &advice) != nil {
			return empty, bad
		}
		return advice, nil
	}
	return read, transport.CloseIdleConnections, nil
}
