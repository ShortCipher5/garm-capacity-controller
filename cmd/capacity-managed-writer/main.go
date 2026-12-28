package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedwriter"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type writerAnchorConfiguration struct {
	writeranchor.ClientConfig
	TLS securefiles.TLSFiles `json:"tls"`
}

type guardianStockReaderConfiguration struct {
	managedwriter.GuardianStockReader
	CertificateFile string `json:"certificate_file"`
}

type gatewayAllocatorReaderConfiguration struct {
	Leaf            string `json:"client_leaf"`
	SPKI            string `json:"client_spki_sha256"`
	CertificateFile string `json:"certificate_file"`
}
type configuration struct {
	GatewayAllocatorReader *gatewayAllocatorReaderConfiguration `json:"gateway_allocator_reader,omitempty"`
	PlannerReaders         []struct {
		Leaf            string `json:"client_leaf"`
		CertificateFile string `json:"certificate_file"`
	} `json:"planner_stock_readers,omitempty"`
	GuardianStockReaders           []guardianStockReaderConfiguration `json:"guardian_stock_readers,omitempty"`
	DormantStock022SHA256          string                             `json:"dormant_stock_v0_2_2_sha256,omitempty"`
	AdditionalScopesFile           string                             `json:"additional_scopes_file,omitempty"`
	SiteCutover                    *siteCutoverConfig                 `json:"tier3_site_cutover,omitempty"`
	SiteAssignments                bool                               `json:"tier3_site_assignments,omitempty"`
	SiteCollectorLeaf              string                             `json:"tier3_collector_leaf,omitempty"`
	SiteCollectorCertificate       string                             `json:"tier3_collector_certificate_file,omitempty"`
	ReadOnly                       bool                               `json:"read_only"`
	SourceInspectorLeaf            string                             `json:"source_inspector_leaf,omitempty"`
	SourceInspectorCertificateFile string                             `json:"source_inspector_certificate_file,omitempty"`
	ClientCertificateFile          string                             `json:"client_certificate_file"`
	Boundary                       managedgarm.Specification          `json:"boundary"`
	TLS                            securefiles.TLSFiles               `json:"tls"`
	ClientLeaf                     string                             `json:"client_leaf"`
	Journal                        string                             `json:"journal"`
	JournalLineage                 string                             `json:"journal_lineage"`
	LocalCustody                   *garmmanagement.WriterCustodyPin   `json:"local_custody,omitempty"`
	WriterAnchor                   *writerAnchorConfiguration         `json:"writer_anchor,omitempty"`
	Providers                      []string                           `json:"providers"`
	Pools                          []string                           `json:"pools"`
	Repositories                   []string                           `json:"repositories"`
}

func run(ctx context.Context, args []string) error {
	if len(args) != 1 || os.Geteuid() != 0 {
		return managedgarm.ErrBoundary
	}
	if managedgarm.ValidateSupervisorFilePath(args[0]) != nil {
		return managedgarm.ErrBoundary
	}
	raw, e := securefiles.Read(args[0], 1<<20)
	if e != nil {
		return e
	}
	var c configuration
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return managedgarm.ErrBoundary
	}
	if c.SiteAssignments != (c.SiteCutover != nil) || c.SiteAssignments && (c.LocalCustody != nil || c.WriterAnchor != nil) {
		return managedgarm.ErrBoundary
	}
	if c.SiteAssignments != (c.SiteCollectorLeaf != "" && c.SiteCollectorCertificate != "") ||
		(c.SiteCollectorLeaf == "") != (c.SiteCollectorCertificate == "") {
		return managedgarm.ErrBoundary
	}
	if c.WriterAnchor != nil && (!c.ReadOnly || c.LocalCustody == nil || c.WriterAnchor.Binding.Lineage != c.JournalLineage) {
		return writeranchor.ErrUnavailable
	}
	if c.LocalCustody != nil {
		// Custody is not GARM mutation authority. Keeping the root config
		// outside the journal directory alone is not an independent backup
		// policy; deployment must protect it in a separate restore domain.
		if !c.ReadOnly || managedgarm.ValidateSupervisorFilePath(c.LocalCustody.LockPath) != nil ||
			!configOutsideJournalStorage(args[0], c.Journal) {
			return garmmanagement.ErrWriterCustodyUnavailable
		}
	}
	options := managedwriter.Options{ReadOnly: c.ReadOnly, DormantStock022SHA256: c.DormantStock022SHA256}
	releaseSite := func() {}
	if c.SiteAssignments {
		var err error
		var releaseOwner func()
		options, releaseSite, releaseOwner, err = prepareManagedSite(ctx, *c.SiteCutover, c.ReadOnly)
		if err != nil {
			return err
		}
		defer releaseSite()
		defer releaseOwner()
	}
	if c.AdditionalScopesFile != "" && managedgarm.ValidateSupervisorFilePath(c.AdditionalScopesFile) != nil {
		return managedgarm.ErrBoundary
	}
	options.AdditionalScopesFile = c.AdditionalScopesFile
	for _, path := range []string{c.TLS.CA, c.TLS.Certificate, c.TLS.Key, c.ClientCertificateFile, c.Journal} {
		if managedgarm.ValidateSupervisorFilePath(path) != nil {
			return managedgarm.ErrBoundary
		}
	}
	trust, e := securefiles.LoadTLS(c.TLS)
	if e != nil {
		return e
	}
	if len(trust.Certificates) != 1 || len(trust.Certificates[0].Certificate) == 0 {
		return managedgarm.ErrBoundary
	}
	serverLeaf := sha256.Sum256(trust.Certificates[0].Certificate[0])
	if c.ClientLeaf == hex.EncodeToString(serverLeaf[:]) || c.ClientLeaf == c.Boundary.GarmServerFingerprint {
		return managedgarm.ErrBoundary
	}
	clientCert, e := readRoleCertificate(c.ClientCertificateFile, c.ClientLeaf)
	if e != nil {
		return e
	}
	stockCert, e := readRoleCertificate(filepath.Join(c.Boundary.AdminSecretDirectory, "api-cert.pem"), c.Boundary.GarmServerFingerprint)
	if e != nil {
		return e
	}
	serverCert, e := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if e != nil || !separateRoleKeys(clientCert, serverCert, stockCert) {
		return managedgarm.ErrBoundary
	}
	if (c.SourceInspectorLeaf == "") != (c.SourceInspectorCertificateFile == "") {
		return managedgarm.ErrBoundary
	}
	roles := []*x509.Certificate{clientCert, serverCert, stockCert}
	if c.SourceInspectorLeaf != "" {
		inspector, e := readRoleCertificate(c.SourceInspectorCertificateFile, c.SourceInspectorLeaf)
		if e != nil || !separateRoleKeys(inspector, serverCert, stockCert) || bytes.Equal(inspector.RawSubjectPublicKeyInfo, clientCert.RawSubjectPublicKeyInfo) {
			return managedgarm.ErrBoundary
		}
		roles = append(roles, inspector)
	}
	if c.SiteAssignments {
		collector, err := readRoleCertificate(c.SiteCollectorCertificate, c.SiteCollectorLeaf)
		if err != nil {
			return managedgarm.ErrBoundary
		}
		for _, other := range roles {
			if bytes.Equal(collector.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
				return managedgarm.ErrBoundary
			}
		}
		options.SiteCollectorLeaf = c.SiteCollectorLeaf
		roles = append(roles, collector)
	}
	if len(c.GuardianStockReaders) != 0 && (len(c.GuardianStockReaders) != 2 || c.SiteAssignments || c.LocalCustody != nil || c.AdditionalScopesFile != "") {
		return managedgarm.ErrBoundary
	}
	for _, guardian := range c.GuardianStockReaders {
		cert, err := readRoleCertificate(guardian.CertificateFile, guardian.Leaf)
		if err != nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
			return managedgarm.ErrBoundary
		}
		for _, other := range roles {
			if bytes.Equal(cert.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
				return managedgarm.ErrBoundary
			}
		}
		roles = append(roles, cert)
		options.GuardianStockReaders = append(options.GuardianStockReaders, guardian.GuardianStockReader)
	}
	if len(c.PlannerReaders) != 0 && (len(c.PlannerReaders) != 2 || len(c.GuardianStockReaders) != 2) {
		return managedgarm.ErrBoundary
	}
	for _, planner := range c.PlannerReaders {
		cert, err := readRoleCertificate(planner.CertificateFile, planner.Leaf)
		if err != nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
			return managedgarm.ErrBoundary
		}
		for _, other := range roles {
			if bytes.Equal(cert.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
				return managedgarm.ErrBoundary
			}
		}
		roles = append(roles, cert)
		options.PlannerLeaves = append(options.PlannerLeaves, planner.Leaf)
	}
	if c.GatewayAllocatorReader != nil {
		g := c.GatewayAllocatorReader
		if !c.ReadOnly || c.DormantStock022SHA256 != managedgarm.StockGARM022AMD64SHA256 || len(c.GuardianStockReaders) != 2 || len(c.PlannerReaders) != 2 || c.SiteAssignments || c.LocalCustody != nil || c.WriterAnchor != nil || c.AdditionalScopesFile != "" {
			return managedgarm.ErrBoundary
		}
		cert, err := readRoleCertificate(g.CertificateFile, g.Leaf)
		if err != nil || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
			return managedgarm.ErrBoundary
		}
		key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if len(cert.RawSubjectPublicKeyInfo) == 0 || hex.EncodeToString(key[:]) != g.SPKI {
			return managedgarm.ErrBoundary
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: trust.RootCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return managedgarm.ErrBoundary
		}
		for _, other := range roles {
			if bytes.Equal(cert.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) || bytes.Equal(cert.Raw, other.Raw) {
				return managedgarm.ErrBoundary
			}
		}
		roles = append(roles, cert)
		options.GatewayAllocatorLeaf = g.Leaf
		options.GatewayAllocatorSPKI = g.SPKI
	}
	var anchor *writeranchor.Client
	if c.WriterAnchor != nil {
		a := c.WriterAnchor
		for _, path := range []string{a.TLS.CA, a.TLS.Certificate, a.TLS.Key} {
			if managedgarm.ValidateSupervisorFilePath(path) != nil {
				return writeranchor.ErrUnavailable
			}
		}
		anchorTLS, err := securefiles.LoadTLS(a.TLS)
		if err != nil {
			return writeranchor.ErrUnavailable
		}
		anchor, err = writeranchor.NewClient(a.ClientConfig, anchorTLS)
		if err != nil || !anchor.SeparateRoleKeys(roles...) {
			return writeranchor.ErrUnavailable
		}
	}
	trust.ClientCAs = trust.RootCAs
	trust.ClientAuth = tls.RequireAndVerifyClientCert
	if c.LocalCustody != nil {
		custody, e := garmmanagement.OpenWriterCustody(ctx, c.Journal, c.JournalLineage, *c.LocalCustody)
		if e != nil {
			return e
		}
		defer custody.Close()
		var service *managedwriter.Service
		if anchor != nil {
			service, e = managedwriter.NewReadOnlyServiceWithAnchor(ctx, c.Boundary, custody, anchor, trust, c.ClientLeaf, c.SourceInspectorLeaf, c.Providers, c.Pools, c.Repositories, c.AdditionalScopesFile)
		} else {
			service, e = managedwriter.NewReadOnlyServiceWithCustody(ctx, c.Boundary, custody, trust, c.ClientLeaf, c.SourceInspectorLeaf, c.Providers, c.Pools, c.Repositories, c.AdditionalScopesFile)
		}
		if e != nil {
			return e
		}
		defer service.Close()
		return service.Wait(ctx)
	}
	journal, e := garmmanagement.OpenJournal(c.Journal, c.JournalLineage)
	if e != nil {
		return e
	}
	defer journal.Close()
	service, e := managedwriter.NewServiceWithOptions(ctx, c.Boundary, journal, trust, c.ClientLeaf, c.SourceInspectorLeaf, c.Providers, c.Pools, c.Repositories, options)
	if e != nil {
		return e
	}
	releaseSite()
	defer service.Close()
	return service.Wait(ctx)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, managedWriterRefusal(err))
		os.Exit(1)
	}
}

func configOutsideJournalStorage(config, journal string) bool {
	rel, err := filepath.Rel(filepath.Dir(journal), config)
	return err == nil && (rel == ".." || strings.HasPrefix(rel, "../"))
}

func managedWriterRefusal(err error) string {
	switch {
	case errors.Is(err, writeranchor.ErrHeld):
		return "managed read-only startup refused: independent custodian retains a pending original advance; inspect it without retrying"
	case errors.Is(err, writeranchor.ErrConflict):
		return "managed read-only startup refused: independent epoch, journal identity or checkpoint differs; preserve original state"
	case errors.Is(err, writeranchor.ErrUnavailable):
		return "managed read-only startup refused: independent custodian unavailable or unverified; no local fallback to an older checkpoint"
	case errors.Is(err, garmmanagement.ErrWriterCustodyBusy):
		return "managed read-only startup refused: another local owner holds custody; keep the current journal and listener untouched"
	case errors.Is(err, garmmanagement.ErrWriterCheckpointMismatch):
		return "managed read-only startup refused: retained checkpoint or owner file differs; preserve original state and inspect before recovery"
	case errors.Is(err, garmmanagement.ErrWriterCustodyUnavailable):
		return "managed read-only startup refused: local custody unavailable; verify the protected lock and retained journal without repinning or enabling writes"
	default:
		return "managed stock writer unavailable; no capacity increase authorized"
	}
}

func readRoleCertificate(path, pin string) (*x509.Certificate, error) {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return nil, managedgarm.ErrBoundary
	}
	raw, e := securefiles.Read(path, 16384)
	if e != nil {
		return nil, managedgarm.ErrBoundary
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, managedgarm.ErrBoundary
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return nil, managedgarm.ErrBoundary
	}
	sum := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(sum[:]) != pin {
		return nil, managedgarm.ErrBoundary
	}
	return cert, nil
}
func separateRoleKeys(client, server, stock *x509.Certificate) bool {
	if client == nil || server == nil || stock == nil || len(client.RawSubjectPublicKeyInfo) == 0 || len(server.RawSubjectPublicKeyInfo) == 0 || len(stock.RawSubjectPublicKeyInfo) == 0 {
		return false
	}
	return !bytes.Equal(client.RawSubjectPublicKeyInfo, server.RawSubjectPublicKeyInfo) && !bytes.Equal(client.RawSubjectPublicKeyInfo, stock.RawSubjectPublicKeyInfo) && !bytes.Equal(server.RawSubjectPublicKeyInfo, stock.RawSubjectPublicKeyInfo)
}
