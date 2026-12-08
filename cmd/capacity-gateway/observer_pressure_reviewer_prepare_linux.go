//go:build linux

package main

import (
	"crypto/tls"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// The caller owns credential loading and selects it from independently
// reviewed, fixed host/role identities. No file paths or credentials belong
// in the parsed metadata.
type observerPressureReviewerTLSMaterial struct {
	host   string
	role   enrolledmonitoring.ReviewRole
	roots  [][]byte
	client tls.Certificate
}

type observerPressureReviewerTLSIdentity struct {
	host string
	role enrolledmonitoring.ReviewRole
}

// Omission leaves review disabled. A configured roster must account for
// every supplied material once. The binder validates the leaf/key/SPKI,
// freezes the credential bytes and independently enforces the source roster's
// inherited pin union. No requests are made during preparation.
func prepareObserverPressureReviewerMetadata(sources *observerPressureSources, cfg *observerPressureReviewerConfig, materials []observerPressureReviewerTLSMaterial, reservedSPKIs []string) (*observerPressureReviewBindings, error) {
	bad := gatewayrpc.ErrConfiguration
	if cfg == nil {
		if len(materials) != 0 {
			return nil, bad
		}
		return nil, nil
	}
	if cfg.Version != 1 || len(cfg.Hosts) == 0 || len(cfg.Hosts) > maxObserverPressureCohorts || len(materials) != 2*len(cfg.Hosts) {
		return nil, bad
	}
	byIdentity := make(map[observerPressureReviewerTLSIdentity]observerPressureReviewerTLSMaterial, len(materials))
	for _, m := range materials {
		identity := observerPressureReviewerTLSIdentity{m.host, m.role}
		if _, found := byIdentity[identity]; found || !observerPressureHostID.MatchString(m.host) ||
			(m.role != enrolledmonitoring.EnrollmentReviewer && m.role != enrolledmonitoring.ObserverReviewer) {
			return nil, bad
		}
		byIdentity[identity] = m
	}
	consume := func(host string, role enrolledmonitoring.ReviewRole, endpoint observerPressureReviewerEndpointConfig) (enrolledmonitoring.PressureReviewerTransport, bool) {
		identity := observerPressureReviewerTLSIdentity{host, role}
		material, found := byIdentity[identity]
		if !found {
			return enrolledmonitoring.PressureReviewerTransport{}, false
		}
		delete(byIdentity, identity)
		return enrolledmonitoring.PressureReviewerTransport{
			Address: endpoint.Address, ServerName: endpoint.ServerName, ServerSPKI: endpoint.ServerSPKI, ClientSPKI: endpoint.ClientSPKI,
			RootCertificatesDER: material.roots, ClientCertificate: material.client,
		}, true
	}
	bindings := make([]observerPressureReviewerBinding, 0, len(cfg.Hosts))
	for _, row := range cfg.Hosts {
		e, eOK := consume(row.Host, enrolledmonitoring.EnrollmentReviewer, row.Enrollment)
		o, oOK := consume(row.Host, enrolledmonitoring.ObserverReviewer, row.Observer)
		if !eOK || !oOK {
			return nil, bad
		}
		bindings = append(bindings, observerPressureReviewerBinding{host: row.Host, enrollment: e, observer: o})
	}
	if len(byIdentity) != 0 {
		return nil, bad
	}
	return prepareObserverPressureReviewBindings(sources, bindings, reservedSPKIs)
}
