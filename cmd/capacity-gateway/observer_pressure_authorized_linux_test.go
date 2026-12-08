//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func observerPressurePreparedBundleFixture(t *testing.T) ([]byte, *observerPressurePilotApprovalBundle, context.CancelFunc, time.Time) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, body []byte) (string, [sha256.Size]byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		return path, sha256.Sum256(body)
	}
	key := func(private any) []byte {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	c := observerPressureFixture(t, "east", "192.0.2.10", 10)
	ref := c.transport.Target.CredentialRef
	authority, withdraw := context.WithCancel(t.Context())
	t.Cleanup(withdraw)
	sshPath, sshDigest := write("pressure-key", key(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))))
	bundle := &observerPressurePilotApprovalBundle{
		authority: authority, hosts: []string{c.host},
		files: observerPressurePilotFiles{sshKeys: map[string]string{ref: sshPath}},
		fileApproval: observerPressurePilotFileApproval{
			sshKeys:   map[string][sha256.Size]byte{ref: sshDigest},
			reviewers: make(map[observerPressureReviewerTLSIdentity]observerPressurePilotTLSDigests),
		},
	}
	var err error
	bundle.reservations, err = assembleObserverPressureReservations(observerPressureReservationTopology{
		dashboardComplete: true, inventoryComplete: true, stockComplete: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := observerPressureReviewerHostConfig{Host: c.host}
	for i, role := range []enrolledmonitoring.ReviewRole{enrolledmonitoring.EnrollmentReviewer, enrolledmonitoring.ObserverReviewer} {
		endpoint := observerPressureReviewBindingEndpoint(t, i+1)
		name := string(rune('a' + i))
		ca, caDigest := write(name+"-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpoint.RootCertificatesDER[0]}))
		keyPath, keyDigest := write(name+"-key", key(endpoint.ClientCertificate.PrivateKey))
		bundle.files.reviewers = append(bundle.files.reviewers, observerPressurePilotReviewerFiles{host: c.host, role: role,
			tls: securefiles.TLSFiles{CA: ca, Certificate: ca, Key: keyPath}})
		bundle.fileApproval.reviewers[observerPressureReviewerTLSIdentity{c.host, role}] = observerPressurePilotTLSDigests{
			ca: caDigest, certificate: caDigest, key: keyDigest,
		}
		d := observerPressureReviewerEndpointConfig{Address: endpoint.Address, ServerName: endpoint.ServerName,
			ServerSPKI: endpoint.ServerSPKI, ClientSPKI: endpoint.ClientSPKI}
		if i == 0 {
			descriptor.Enrollment = d
		} else {
			descriptor.Observer = d
		}
	}
	rawMetadata, err := json.Marshal(observerPressureReviewerConfig{Version: 1, Hosts: []observerPressureReviewerHostConfig{descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	bundle.files.reviewerMetadata, bundle.fileApproval.reviewerMetadata = write("reviewers.json", rawMetadata)
	now := time.Now()
	expiry := now.Add(time.Hour).Truncate(time.Second)
	raw := marshalObserverPressureManifest(t, observerPressureManifest{
		Version: observerPressureManifestVersion, NotBeforeUnix: now.Add(-time.Minute).Unix(), ExpiresUnix: expiry.Unix(),
		Cohorts: []observerPressureManifestCohort{{Host: c.host, Monitoring: c.monitoring, Transport: c.transport,
			EnrollmentReviewer: c.enrollmentReviewer, ObserverReviewer: c.observerReviewer}},
	})
	bundle.digest = sha256.Sum256(raw)
	return raw, bundle, withdraw, expiry
}

func TestAuthorizedObserverPressurePreparationComposesExactDormantInputs(t *testing.T) {
	if prepared, err := prepareAuthorizedObserverPressurePilot(nil, nil); prepared != nil || err != nil {
		t.Fatal("default reached pilot preparation")
	}
	raw, bundle, withdraw, expiry := observerPressurePreparedBundleFixture(t)
	prepared, err := prepareAuthorizedObserverPressurePilot(raw, bundle)
	if err != nil || prepared == nil || !prepared.expiry.Equal(expiry) || !prepared.live() {
		t.Fatalf("valid dormant pilot failed: %v", err)
	}
	addon := prepared.addon.(*reviewedObserverPressureAddon)
	if addon.runtime.started.Load() || addon.reviews.sources.history != nil {
		t.Fatal("preparation started runtime or enabled history")
	}
	approval := bundle.fileApproval.reviewerMetadata
	bundle.fileApproval.reviewerMetadata = bundle.digest
	if got, err := prepareAuthorizedObserverPressurePilot(raw, bundle); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("manifest approval incorrectly substituted for reviewer file approval")
	}
	bundle.fileApproval.reviewerMetadata = approval
	withdraw()
	if prepared.live() {
		t.Fatal("revoked dormant pilot remained eligible")
	}
	if got, err := prepareAuthorizedObserverPressurePilot(raw, bundle); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("revoked authority prepared another pilot")
	}
}

type observerPressureOwnerStub struct {
	started chan context.Context
}

func (s observerPressureOwnerStub) attach(*observerview.Handler) {}

func (s observerPressureOwnerStub) run(ctx context.Context) {
	s.started <- ctx
	<-ctx.Done()
}

func TestAuthorizedObserverPressureOwnerHonorsExpiryWithdrawalAndShutdown(t *testing.T) {
	for _, finish := range []string{"expiry", "withdrawal", "shutdown"} {
		t.Run(finish, func(t *testing.T) {
			authority, withdraw := context.WithCancel(t.Context())
			defer withdraw()
			shutdown, stop := context.WithCancel(t.Context())
			defer stop()
			started := make(chan context.Context, 1)
			finished := make(chan struct{})
			expiry := time.Now().Add(time.Hour)
			if finish == "expiry" {
				expiry = time.Now().Add(time.Second)
			}
			a := &authorizedObserverPressureAddon{addon: observerPressureOwnerStub{started}, authority: authority, expiry: expiry}
			go func() {
				defer close(finished)
				a.run(shutdown)
			}()
			select {
			case owner := <-started:
				if got, ok := owner.Deadline(); !ok || !got.Equal(expiry) {
					t.Fatalf("owner did not inherit exact manifest expiry: %v", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("eligible owner did not start")
			}
			switch finish {
			case "withdrawal":
				withdraw()
			case "shutdown":
				stop()
			}
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("poller owner outlived authority")
			}
		})
	}
}

func TestAuthorizedObserverPressureOwnerDoesNotRunWithoutLiveAuthority(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, a := range []*authorizedObserverPressureAddon{
		nil,
		{authority: ctx, expiry: time.Now().Add(time.Hour)},
		{authority: context.Background(), expiry: time.Now().Add(time.Hour)},
		{authority: t.Context(), expiry: time.Now().Add(-time.Second)},
	} {
		started := make(chan context.Context, 1)
		if a != nil {
			a.addon = observerPressureOwnerStub{started}
		}
		shutdown, stop := context.WithTimeout(t.Context(), time.Second)
		a.run(shutdown)
		stop()
		select {
		case <-started:
			t.Fatal("uncancellable, withdrawn or expired authority started owner")
		default:
		}
	}
}
