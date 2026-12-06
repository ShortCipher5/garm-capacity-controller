//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

const maxAllocatorPressureAge = 30 * time.Second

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
	read, closeClient, err := openAllocatorPressureAdvice(cfg)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context) (pressurehold.Snapshot, error) {
		advice, err := read(ctx)
		if err != nil {
			return pressurehold.Snapshot{}, err
		}
		return cfg.snapshot(advice, time.Now())
	}, closeClient, nil
}

func openAllocatorPressureAdvice(cfg allocatorPressureAdvisoryConfig) (func(context.Context) (observerview.PressureAdvice, error), func(), error) {
	bad := gatewayrpc.ErrConfiguration
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || !net.ParseIP(endpoint.Hostname()).IsLoopback() || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" ||
		cfg.TLS.Certificate != "" || cfg.TLS.Key != "" ||
		cfg.Epoch == 0 || !observerPressureHostID.MatchString(cfg.Host) ||
		!observerPressurePin(cfg.Roster) || !observerPressurePin(cfg.ServerSPKI) {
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
	if !observerPressurePin(secret) {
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

func (cfg allocatorPressureAdvisoryConfig) snapshot(advice observerview.PressureAdvice, now time.Time) (pressurehold.Snapshot, error) {
	var empty pressurehold.Snapshot
	s := advice.State
	if advice.Host != cfg.Host || advice.Epoch != cfg.Epoch || advice.Roster != cfg.Roster || !s.Available ||
		s.Revision < 0 || s.Revision > 4095 || s.Held != (s.Revision%2 == 1) {
		return empty, gatewayrpc.ErrConfiguration
	}
	if !s.Held && (s.Status != "not_blocked_by_pressure" || s.Observed.IsZero() || s.Observed.After(now) || now.Sub(s.Observed) >= maxAllocatorPressureAge) {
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

func buildActivePressureVeto(cfg allocatorPressureAdvisoryConfig, lineage string) (brokerinput.ActivePlacementVeto, func(), error) {
	read, closeClient, err := openAllocatorPressureAdvice(cfg)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, state tier1writer.PlanningStateResponse, grants []admission.BrokerGrantSpec) (time.Time, error) {
		advice, err := read(ctx)
		if err != nil {
			return time.Time{}, brokerinput.ErrPlacementPressureUnavailable
		}
		return cfg.activePlacementDeadline(advice, lineage, state, grants, time.Now())
	}, closeClient, nil
}

func (cfg allocatorPressureAdvisoryConfig) activePlacementDeadline(advice observerview.PressureAdvice, lineage string, state tier1writer.PlanningStateResponse, grants []admission.BrokerGrantSpec, now time.Time) (time.Time, error) {
	bad := brokerinput.ErrPlacementPressureUnavailable
	authority := advice.Placement
	if _, err := cfg.snapshot(advice, now); err != nil || !observerPressurePin(lineage) || authority.WriterLineage != lineage ||
		state.Generation == 0 || authority.WriterGeneration != state.Generation || authority.DomainBinding <= 0 ||
		len(authority.PoolRevisions) == 0 || len(authority.PoolRevisions) > 128 || len(grants) == 0 {
		return time.Time{}, bad
	}
	for _, grant := range grants {
		pool, ok := state.State.PoolProfiles[grant.Authority.PoolID]
		if !ok || grant.Host != cfg.Host || pool.Authority != grant.Authority || pool.Sequence <= 0 ||
			authority.PoolRevisions[pool.Pool] != pool.Sequence || len(pool.Domains) != 1 ||
			pool.Domains[0].Host != grant.Host || pool.Domains[0].Sequence != authority.DomainBinding ||
			pool.Domains[0].HostBindingSequence != grant.HostBindingSequence {
			return time.Time{}, bad
		}
	}
	if advice.State.Held {
		return time.Time{}, brokerinput.ErrPlacementPressureHeld
	}
	return advice.State.Observed.Add(maxAllocatorPressureAge), nil
}
