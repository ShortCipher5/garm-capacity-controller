//go:build linux

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"golang.org/x/crypto/ssh"
)

func TestPrepareObserverPressureReviewerMetadataMatchesExactHostRole(t *testing.T) {
	east := observerPressureFixture(t, "east", "192.0.2.10", 10)
	west := observerPressureFixture(t, "west", "192.0.2.11", 20)
	sources, err := prepareObserverPressureSources([]observerPressureCohort{east, west}, nil, nil, func(context.Context, string) (ssh.Signer, error) {
		t.Fatal("unexpected credential loading")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(host string, role enrolledmonitoring.ReviewRole, i int) (observerPressureReviewerEndpointConfig, observerPressureReviewerTLSMaterial) {
		e := observerPressureReviewBindingEndpoint(t, i)
		return observerPressureReviewerEndpointConfig{Address: e.Address, ServerName: e.ServerName, ServerSPKI: e.ServerSPKI, ClientSPKI: e.ClientSPKI},
			observerPressureReviewerTLSMaterial{host: host, role: role, roots: e.RootCertificatesDER, client: e.ClientCertificate}
	}
	ee, em := endpoint("east", enrolledmonitoring.EnrollmentReviewer, 1)
	eo, om := endpoint("east", enrolledmonitoring.ObserverReviewer, 2)
	we, wm := endpoint("west", enrolledmonitoring.EnrollmentReviewer, 3)
	wo, wom := endpoint("west", enrolledmonitoring.ObserverReviewer, 4)
	cfg := &observerPressureReviewerConfig{Version: 1, Hosts: []observerPressureReviewerHostConfig{{"east", ee, eo}, {"west", we, wo}}}
	materials := []observerPressureReviewerTLSMaterial{wom, em, wm, om}
	if got, err := prepareObserverPressureReviewerMetadata(sources, nil, nil, nil); got != nil || err != nil {
		t.Fatalf("omission didn't disable: %v", err)
	}
	if got, err := prepareObserverPressureReviewerMetadata(sources, cfg, materials, nil); got == nil || err != nil || len(got.refreshers) != 2 {
		t.Fatalf("exact join failed: %v", err)
	}
	for host, p := range sources.reviews {
		if _, err := p.Current(t.Context(), host); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
			t.Fatalf("preparation conferred authority: %v", err)
		}
	}
	omit := materials[:3]
	extra := append(append([]observerPressureReviewerTLSMaterial{}, materials...), om)
	wrongHost := []observerPressureReviewerTLSMaterial{wom, em, wm, om}
	wrongHost[3].host = "north"
	wrongRole := []observerPressureReviewerTLSMaterial{wom, em, wm, om}
	wrongRole[3].role = enrolledmonitoring.EnrollmentReviewer
	swapped := []observerPressureReviewerTLSMaterial{wom, em, wm, om}
	swapped[1].client, swapped[3].client = swapped[3].client, swapped[1].client
	for name, gotInputs := range map[string][]observerPressureReviewerTLSMaterial{"omitted": omit, "extra": extra, "foreign": wrongHost, "duplicate role": wrongRole, "wrong client SPKI": swapped} {
		t.Run(name, func(t *testing.T) {
			if got, err := prepareObserverPressureReviewerMetadata(sources, cfg, gotInputs, nil); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatalf("unsafe binding: %v", err)
			}
		})
	}
	if got, err := prepareObserverPressureReviewerMetadata(sources, nil, materials, nil); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("orphaned credentials accepted: %v", err)
	}
}
