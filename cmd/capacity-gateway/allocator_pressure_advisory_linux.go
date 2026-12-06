//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type allocatorPressureAdvisoryConfig struct {
	Endpoint   string               `json:"endpoint"`
	TLS        securefiles.TLSFiles `json:"tls"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TokenFile  string               `json:"token_file"`
	Host       string               `json:"host"`
	Epoch      uint64               `json:"epoch"`
	Roster     string               `json:"roster_sha256"`
}

func buildAllocatorPressureAdvisory(cfg allocatorPressureAdvisoryConfig) (func(context.Context) (pressurehold.Snapshot, error), func(), error) {
	bad := gatewayrpc.ErrConfiguration
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || !net.ParseIP(endpoint.Hostname()).IsLoopback() || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		cfg.Epoch == 0 || !observerPressureHostID.MatchString(cfg.Host) ||
		!observerPressurePin(cfg.Roster) || !observerPressurePin(cfg.ServerSPKI) {
		return nil, nil, bad
	}
	trust, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return nil, nil, err
	}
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
	if !observerPressurePin(secret) {
		return nil, nil, bad
	}
	transport := &http.Transport{TLSClientConfig: pinned, DisableKeepAlives: true, ResponseHeaderTimeout: 4 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(ctx context.Context) (pressurehold.Snapshot, error) {
		var empty pressurehold.Snapshot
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
		raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(raw) > 4096 || response.StatusCode != http.StatusOK {
			return empty, bad
		}
		var advice observerview.PressureAdvice
		if gatewayrpc.Decode(bytes.NewReader(raw), &advice) != nil {
			return empty, bad
		}
		return cfg.snapshot(advice, time.Now())
	}
	return read, transport.CloseIdleConnections, nil
}

func (cfg allocatorPressureAdvisoryConfig) snapshot(advice observerview.PressureAdvice, now time.Time) (pressurehold.Snapshot, error) {
	var empty pressurehold.Snapshot
	s := advice.State
	if advice.Host != cfg.Host || advice.Epoch != cfg.Epoch || advice.Roster != cfg.Roster || !s.Available ||
		s.Revision < 0 || s.Revision > 4095 || s.Held != (s.Revision%2 == 1) {
		return empty, gatewayrpc.ErrConfiguration
	}
	if !s.Held && (s.Status != "not_blocked_by_pressure" || s.Observed.IsZero() || s.Observed.After(now) || now.Sub(s.Observed) > 30*time.Second) {
		return empty, gatewayrpc.ErrConfiguration
	}
	if s.Held {
		// Fresh healthy recovery guidance does not clear or change the hold.
		advice.State.Status = "sustained_pressure_held"
		advice.State.Observed = time.Time{}
	}
	raw, err := json.Marshal(advice)
	if err != nil {
		return empty, err
	}
	token := sha256.Sum256(raw)
	return pressurehold.Snapshot{Token: token, Hosts: []pressurehold.HostRevision{{
		RosterHost: pressurehold.RosterHost{Host: advice.Host, BindingDigest: advice.Roster}, Held: s.Held, Revision: s.Revision,
	}}}, nil
}
