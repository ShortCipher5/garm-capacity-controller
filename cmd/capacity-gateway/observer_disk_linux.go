package main

import (
	"crypto/tls"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

// The association must be reviewed out-of-band, including which Incus daemon
// owns the held filesystem. An SSH label alone is not that association.
type observerDiskRoute struct {
	TargetReviewSHA256 string                             `json:"ssh_target_review_sha256"`
	Route              remoteRunnerDiskRouteConfiguration `json:"route"`
}

func buildObserverDisks(c observerDashboardConfig, reserve func(*tls.Config) bool) (map[string]observerview.ReviewedPoolSource, error) {
	if len(c.ReviewedRunnerPools) == 0 {
		return nil, nil
	}
	if len(c.ReviewedRunnerPools) > 8 {
		return nil, errRemoteRunnerDiskConfig
	}
	var config remoteRunnerDiskConfiguration
	hosts := map[string]hostConfiguration{}
	for _, v := range c.ReviewedRunnerPools {
		r := v.Route
		target, ok := c.WholeHosts[r.HostID]
		if !ok || v.TargetReviewSHA256 != sshinventory.ReviewDigest(r.HostID, target) {
			return nil, errRemoteRunnerDiskConfig
		}
		if _, dup := hosts[r.HostID]; dup {
			return nil, errRemoteRunnerDiskConfig
		}
		hosts[r.HostID] = hostConfiguration{}
		config.Routes = append(config.Routes, r)
	}
	routes, err := preflightRemoteRunnerDiskRoutes(true, &config, hosts, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make(map[string]observerview.ReviewedPoolSource, len(routes))
	for _, r := range routes {
		// A freshly bound reader uses a dedicated client certificate, never
		// the dashboard, stock or Incus metrics identity.
		t, e := securefiles.LoadTLS(r.config.TLS)
		if e != nil || reserve == nil || !reserve(t) {
			return nil, errRemoteRunnerDiskConfig
		}
		reader, e := remotedisktelemetry.NewHTTPReader(r.config.Origin, r.review, remotedisktelemetry.HTTPClientTrust{TLS: t, ClientKeySHA256: r.clientPin})
		if e != nil {
			return nil, errRemoteRunnerDiskConfig
		}
		out[r.config.HostID] = observerview.ReviewedPoolSource{Review: r.review, Reader: reader}
	}
	return out, nil
}
