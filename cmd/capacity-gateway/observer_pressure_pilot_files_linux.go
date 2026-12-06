//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

// observerPressurePilotFiles is protected deployment input, not public
// reviewer endpoint metadata. A caller still owns reviewed cohort provenance,
// equipped reviewer endpoints, and inherited credential reservations.
type observerPressurePilotFiles struct {
	reviewerMetadata string
	sshKeys          map[string]string
	reviewers        []observerPressurePilotReviewerFiles
}

type observerPressurePilotReviewerFiles struct {
	host string
	role enrolledmonitoring.ReviewRole
	tls  securefiles.TLSFiles
}

// observerPressurePilotFileApproval holds independently approved SHA-256
// values for the exact reviewer metadata and each configured credential role.
// Paths and file bytes cannot supply their own approval. The approval source
// and epoch revocation are separate, unwired deployment responsibilities.
type observerPressurePilotFileApproval struct {
	reviewerMetadata [sha256.Size]byte
	sshKeys          map[string][sha256.Size]byte
	reviewers        map[observerPressureReviewerTLSIdentity]observerPressurePilotTLSDigests
}

type observerPressurePilotTLSDigests struct {
	ca, certificate, key [sha256.Size]byte
}

func observerPressurePilotDigestSet(sum [sha256.Size]byte) bool {
	return sum != ([sha256.Size]byte{})
}

func readObserverPressureApprovedFile(path string, maximum int64, digest [sha256.Size]byte) ([]byte, error) {
	if !observerPressurePilotDigestSet(digest) {
		return nil, gatewayrpc.ErrConfiguration
	}
	raw, err := securefiles.Read(path, maximum)
	if err != nil || len(raw) == 0 || sha256.Sum256(raw) != digest {
		clear(raw)
		return nil, gatewayrpc.ErrConfiguration
	}
	return raw, nil
}

// prepareObserverPressurePilotFromFiles assembles a dormant current-only
// add-on. Omission accesses no files; partial input refuses before startup.
// No stock or inventory key resolver is reused and no request or dial is made.
func prepareObserverPressurePilotFromFiles(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, files *observerPressurePilotFiles, approval *observerPressurePilotFileApproval) (*reviewedObserverPressureAddon, error) {
	return prepareObserverPressurePilotFromFilesWithHistory(cohorts, reservedSPKIs, reservedAliases, files, approval, nil, nil)
}

func prepareObserverPressurePilotFromFilesWithHistory(cohorts []observerPressureCohort, reservedSPKIs, reservedAliases []string, files *observerPressurePilotFiles, approval *observerPressurePilotFileApproval, roster observerview.PressureHistoryRoster, epochs map[string]uint64) (*reviewedObserverPressureAddon, error) {
	if files == nil && approval == nil {
		return nil, nil
	}
	bad := gatewayrpc.ErrConfiguration
	if files == nil || approval == nil || !observerPressurePilotDigestSet(approval.reviewerMetadata) {
		return nil, bad
	}
	frozen, err := freezeObserverPressureCohorts(cohorts, reservedSPKIs, reservedAliases)
	if err != nil || len(frozen) == 0 || len(files.sshKeys) != len(frozen) ||
		len(files.reviewers) != 2*len(frozen) || files.reviewerMetadata == "" ||
		len(approval.sshKeys) != len(files.sshKeys) || len(approval.reviewers) != len(files.reviewers) {
		return nil, bad
	}
	hosts := make([]string, 0, len(frozen))
	knownHosts := make(map[string]bool, len(frozen))
	keyPaths := map[string]bool{}
	for _, cohort := range frozen {
		hosts = append(hosts, cohort.host)
		knownHosts[cohort.host] = true
		ref := cohort.transport.Target.CredentialRef
		path := files.sshKeys[ref]
		if path == "" || keyPaths[path] || !observerPressurePilotDigestSet(approval.sshKeys[ref]) {
			return nil, bad
		}
		keyPaths[path] = true
	}
	identities := map[observerPressureReviewerTLSIdentity]bool{}
	for _, row := range files.reviewers {
		id := observerPressureReviewerTLSIdentity{row.host, row.role}
		digests := approval.reviewers[id]
		if !knownHosts[row.host] || identities[id] ||
			!observerPressurePilotDigestSet(digests.ca) || !observerPressurePilotDigestSet(digests.certificate) ||
			!observerPressurePilotDigestSet(digests.key) ||
			(row.role != enrolledmonitoring.EnrollmentReviewer && row.role != enrolledmonitoring.ObserverReviewer) ||
			row.tls.CA == "" || row.tls.Certificate == "" || row.tls.Key == "" || keyPaths[row.tls.Key] {
			return nil, bad
		}
		identities[id] = true
		keyPaths[row.tls.Key] = true
	}
	raw, err := readObserverPressureApprovedFile(files.reviewerMetadata, maxObserverPressureReviewerConfigBytes, approval.reviewerMetadata)
	if err != nil || len(raw) == 0 {
		return nil, bad
	}
	cfg, err := parseObserverPressureReviewerConfig(raw, hosts, reservedSPKIs)
	if err != nil {
		return nil, bad
	}
	signers := make(map[string]ssh.Signer, len(frozen))
	for _, cohort := range frozen {
		ref := cohort.transport.Target.CredentialRef
		key, err := readObserverPressureApprovedFile(files.sshKeys[ref], 1<<20, approval.sshKeys[ref])
		if err != nil {
			return nil, bad
		}
		signer, err := ssh.ParsePrivateKey(key)
		clear(key)
		if err != nil {
			return nil, bad
		}
		pub, ok := signer.PublicKey().(ssh.CryptoPublicKey)
		if !ok || observerPressureDERPin(pub.CryptoPublicKey()) != cohort.transport.Pins.ClientSPKISHA256 {
			return nil, bad
		}
		signers[ref] = signer
	}
	sources, err := prepareObserverPressureSourcesWithHistory(frozen, reservedSPKIs, reservedAliases, func(ctx context.Context, credential string) (ssh.Signer, error) {
		signer := signers[credential]
		if ctx == nil || ctx.Err() != nil || signer == nil {
			return nil, sshinventory.ErrInventory
		}
		return signer, nil
	}, roster, epochs)
	if err != nil {
		return nil, bad
	}
	materials := make([]observerPressureReviewerTLSMaterial, 0, len(files.reviewers))
	for _, row := range files.reviewers {
		digests := approval.reviewers[observerPressureReviewerTLSIdentity{row.host, row.role}]
		ca, err := readObserverPressureApprovedFile(row.tls.CA, 1<<20, digests.ca)
		if err != nil {
			return nil, bad
		}
		roots, err := observerPressureReviewerRoots(ca)
		if err != nil {
			return nil, bad
		}
		cert, err := readObserverPressureApprovedFile(row.tls.Certificate, 1<<20, digests.certificate)
		if err != nil {
			return nil, bad
		}
		key, err := readObserverPressureApprovedFile(row.tls.Key, 1<<20, digests.key)
		if err != nil {
			return nil, bad
		}
		tls, err := securefiles.LoadTLSFromPEM(ca, cert, key)
		clear(key)
		if err != nil || len(tls.Certificates) != 1 {
			return nil, bad
		}
		materials = append(materials, observerPressureReviewerTLSMaterial{host: row.host, role: row.role, roots: roots, client: tls.Certificates[0]})
	}
	reviews, err := prepareObserverPressureReviewerMetadata(sources, cfg, materials, reservedSPKIs)
	if err != nil {
		return nil, bad
	}
	if roster != nil {
		return newHistoryReviewedObserverPressureAddon(sources, reviews)
	}
	return newReviewedObserverPressureAddon(sources, reviews)
}

// The reviewer transport consumes DER roots. Reuse exactly the configured
// CA file; no platform roots, key files, or non-certificate blocks.
func observerPressureReviewerRoots(raw []byte) ([][]byte, error) {
	var roots [][]byte
	for raw = bytes.TrimSpace(raw); len(raw) != 0; raw = bytes.TrimSpace(raw) {
		if len(roots) >= 8 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, gatewayrpc.ErrConfiguration
		}
		// pem.Decode searches forward after malformed input. First isolate
		// exactly one stanza; a nested BEGIN must never be skipped.
		const end = "\n-----END CERTIFICATE-----"
		i := bytes.Index(raw, []byte(end))
		if i < 0 || bytes.Contains(raw[1:i], []byte("-----BEGIN ")) {
			return nil, gatewayrpc.ErrConfiguration
		}
		endOffset := i + len(end)
		if endOffset < len(raw) {
			switch {
			case raw[endOffset] == '\n':
				endOffset++
			case bytes.HasPrefix(raw[endOffset:], []byte("\r\n")):
				endOffset += 2
			default:
				return nil, gatewayrpc.ErrConfiguration
			}
		}
		block, unconsumed := pem.Decode(raw[:endOffset])
		if block == nil || len(unconsumed) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, gatewayrpc.ErrConfiguration
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, gatewayrpc.ErrConfiguration
		}
		roots = append(roots, block.Bytes)
		raw = raw[endOffset:]
	}
	if len(roots) == 0 {
		return nil, gatewayrpc.ErrConfiguration
	}
	return roots, nil
}
