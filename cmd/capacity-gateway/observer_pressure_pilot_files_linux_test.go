//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestPrepareObserverPressurePilotFromProtectedFiles(t *testing.T) {
	if got, err := prepareObserverPressurePilotFromFiles(nil, nil, nil, nil, nil); got != nil || err != nil {
		t.Fatal("omission enabled pressure")
	}
	if got, err := prepareObserverPressurePilotFromFiles(nil, nil, nil, &observerPressurePilotFiles{}, nil); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("explicit empty config did not refuse")
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func(name string, private any) string {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	c := observerPressureFixture(t, "east", "192.0.2.10", 10)
	pressureKey := key("pressure-key", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize)))
	files := &observerPressurePilotFiles{sshKeys: map[string]string{c.transport.Target.CredentialRef: pressureKey}}
	approvedDigest := func(path string) [sha256.Size]byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(raw)
	}
	approval := &observerPressurePilotFileApproval{
		sshKeys:   map[string][sha256.Size]byte{c.transport.Target.CredentialRef: approvedDigest(pressureKey)},
		reviewers: make(map[observerPressureReviewerTLSIdentity]observerPressurePilotTLSDigests),
	}
	descriptor := observerPressureReviewerHostConfig{Host: "east"}
	for i, role := range []enrolledmonitoring.ReviewRole{enrolledmonitoring.EnrollmentReviewer, enrolledmonitoring.ObserverReviewer} {
		ep := observerPressureReviewBindingEndpoint(t, i+1)
		label := string(rune('a' + i))
		ca := write(label+"-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ep.RootCertificatesDER[0]}))
		files.reviewers = append(files.reviewers, observerPressurePilotReviewerFiles{host: "east", role: role, tls: securefiles.TLSFiles{
			CA: ca, Certificate: ca, Key: key(label+"-key", ep.ClientCertificate.PrivateKey),
		}})
		f := files.reviewers[i].tls
		approval.reviewers[observerPressureReviewerTLSIdentity{"east", role}] = observerPressurePilotTLSDigests{
			ca: approvedDigest(f.CA), certificate: approvedDigest(f.Certificate), key: approvedDigest(f.Key),
		}
		d := observerPressureReviewerEndpointConfig{Address: ep.Address, ServerName: ep.ServerName, ServerSPKI: ep.ServerSPKI, ClientSPKI: ep.ClientSPKI}
		if i == 0 {
			descriptor.Enrollment = d
		} else {
			descriptor.Observer = d
		}
	}
	raw, err := json.Marshal(observerPressureReviewerConfig{Version: 1, Hosts: []observerPressureReviewerHostConfig{descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	files.reviewerMetadata = write("reviewers.json", raw)
	approval.reviewerMetadata = sha256.Sum256(raw)
	prepared, err := prepareObserverPressurePilotFromFiles([]observerPressureCohort{c}, nil, nil, files, approval)
	if err != nil || prepared == nil || prepared.runtime.started.Load() || prepared.reviews.sources.history != nil {
		t.Fatalf("exact fixture did not remain dormant: %v", err)
	}
	if _, err := prepared.reviews.sources.reviews["east"].Current(t.Context(), "east"); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("preparation minted live authority")
	}
	deny := func() {
		t.Helper()
		if got, err := prepareObserverPressurePilotFromFiles([]observerPressureCohort{c}, nil, nil, files, approval); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatalf("invalid role files produced an add-on: %v", err)
		}
	}
	// Same path, owner, mode, schema and valid metadata: exact bytes
	// still differ, so a rewrite must fail before any endpoint can be used.
	if err := os.WriteFile(files.reviewerMetadata, append(bytes.Clone(raw), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	deny()
	write("reviewers.json", raw)
	// Use two independently valid protected TLS key files, but switch the
	// approved role digest. The role may not consume the other key's bytes.
	first := observerPressureReviewerTLSIdentity{"east", enrolledmonitoring.EnrollmentReviewer}
	second := observerPressureReviewerTLSIdentity{"east", enrolledmonitoring.ObserverReviewer}
	original := approval.reviewers[first]
	changed := original
	changed.key = approval.reviewers[second].key
	approval.reviewers[first] = changed
	deny()
	approval.reviewers[first] = original
	roles := files.reviewers[1].role
	files.reviewers[1].role = files.reviewers[0].role
	deny()
	files.reviewers[1].role = roles
	files.sshKeys[c.transport.Target.CredentialRef] = key("wrong-pressure-key", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize)))
	deny()
	files.sshKeys[c.transport.Target.CredentialRef] = pressureKey
	if err := os.Chmod(pressureKey, 0644); err != nil {
		t.Fatal(err)
	}
	deny()
}

func TestObserverPressureReviewerRootsRejectMalformedLeadingStanza(t *testing.T) {
	ep := observerPressureReviewBindingEndpoint(t, 1)
	valid := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ep.RootCertificatesDER[0]})
	for _, bad := range []string{
		"-----BEGIN CERTIFICATE-----\n%%%\n",
		"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
	} {
		joined := append([]byte(bad), valid...)
		if _, err := observerPressureReviewerRoots(joined); !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("malformed leading stanza was skipped")
		}
	}
	roots, err := observerPressureReviewerRoots(append(bytes.Clone(valid), valid...))
	if err != nil || len(roots) != 2 {
		t.Fatalf("two complete certificate stanzas refused: %d %v", len(roots), err)
	}
}
