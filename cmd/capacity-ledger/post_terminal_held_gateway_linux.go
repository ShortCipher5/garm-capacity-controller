//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type heldGatewayConfig struct {
	Review            admission.PostTerminalHeldGatewayReview `json:"review"`
	PriorReviewPacket string                                  `json:"prior_review_packet"`
}

func bytesDigest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (c renewalConfig) verifyHeldGatewayPackage() bool {
	h := c.PostTerminalHeldGateway
	if h == nil || c.PostTerminal == nil || !admission.VerifyPostTerminalHeldGatewayReview(h.Review, *c.PostTerminal, time.Now().UTC()) ||
		h.Review.RoleSourcesSHA256 != admission.PostTerminalRoleSourcesDigest(c.PostTerminalRoleSources) {
		return false
	}
	// The old independent-review packet was explicitly prospective. It is
	// preserved, not elevated into historical signed authority. The fresh
	// independent actual-site signed review cites its exact bytes.
	packet, e := securefiles.Read(h.PriorReviewPacket, 1<<20)
	if e != nil || bytesDigest(packet) != h.Review.PriorReviewPacketSHA256 {
		return false
	}
	doc, e := roleDocument(packet, nil)
	obj, ok := doc.(map[string]any)
	if e != nil || !ok || obj["gateway_draft_sha256"] != h.Review.HeldPlanSHA256 || obj["status"] != "prospective-only-not-independent-evidence" {
		return false
	}
	f := c.Files["gateway"]
	previous, e := securefiles.Read(f.Previous, 1<<20)
	if e != nil || bytesDigest(previous) != h.Review.HeldPlanSHA256 {
		return false
	}
	installed, e := securefiles.Read(f.Installed, 1<<20)
	if e != nil || bytesDigest(installed) != h.Review.SuccessorConfigSHA256 || !filepath.IsAbs(f.Installed) || filepath.Clean(f.Installed) != f.Installed {
		return false
	}
	real, e := filepath.EvalSymlinks(f.Installed)
	if e != nil || real != f.Installed || real == filepath.Join(h.Review.ConfigDirectory, "gateway.json") {
		return false
	}
	sealed := c.Files["sealed-stock-gateway"]
	if sealed.Previous != strings.TrimSuffix(h.Review.ConfigDirectory, "/controller-config")+"/supervisor-admin/initial-provider-transition-intent.json" {
		return false
	}
	old, e := securefiles.Read(sealed.Previous, 1<<20)
	if e != nil || bytesDigest(old) != h.Review.SealedStockReceiptSHA256 {
		return false
	}
	current, e := securefiles.Read(sealed.Installed, 1<<20)
	return e == nil && bytes.Equal(old, current)
}

// Use a structurally strict PEM decoder (single public cert; no keys).
func publicCertificate(path string) (*x509.Certificate, bool) {
	raw, e := securefiles.Read(path, 64<<10)
	if e != nil || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, false
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, false
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	return cert, e == nil
}

func sealedPublicCertificate(ref admission.HeldGatewayPublicFile) (*x509.Certificate, bool) {
	real, e := filepath.EvalSymlinks(ref.Path)
	if e != nil || real != ref.Path {
		return nil, false
	}
	fd, e := syscall.Open(ref.Path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(fd), "sealed public certificate")
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 64<<10 {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Dev) != ref.Device || stat.Ino != ref.Inode || stat.Uid != ref.UID || stat.Gid != ref.GID {
		return nil, false
	}
	raw, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if e != nil || len(raw) > 64<<10 || bytesDigest(raw) != ref.PEMSHA256 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, false
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, false
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	return cert, e == nil
}

func (c renewalConfig) certificate(role string) (admission.RenewalCertificate, bool) {
	var selected admission.RenewalCertificate
	count := 0
	for _, cert := range c.Certificates {
		if cert.Role == role {
			selected = cert
			count++
		}
	}
	return selected, count == 1
}

// The sealed initial-provider receipt pins the gateway TLS server DER,
// not a path. Only this one explicitly typed historical pin can establish
// source membership without a path field, and it still needs real public
// leaf and issuer bytes and the independently reviewed fixed-stage map.
func (c renewalConfig) heldGatewayPinSource(doc any, ref admission.PostTerminalRoleSource) bool {
	h := c.PostTerminalHeldGateway
	if h == nil || ref.Reference != "sealed-gateway-pin" || ref.SnapshotAlias != "sealed-stock-gateway" ||
		ref.ConfigSHA256 != h.Review.SealedStockReceiptSHA256 || ref.ConfigBaseDir != "" || ref.Role != "external-server/managed-gateway-stock" ||
		ref.ConfigField != admission.HeldGatewayPinField(ref.Role) {
		return false
	}
	cert, ok := c.certificate(ref.Role)
	if !ok {
		return false
	}
	leaf, ok := publicCertificate(cert.Previous)
	if !ok {
		return false
	}
	issuer, ok := publicCertificate(cert.PreviousCA)
	if !ok || leaf.CheckSignatureFrom(issuer) != nil {
		return false
	}
	pin, ok := sourceValue(doc, ref.ConfigField)
	if !ok || pin != bytesDigest(leaf.Raw) {
		return false
	}
	// Verify the actual independently measured source bytes, not a
	// caller-authored projection of a previous config. Fixed stage leaf.
	if ref.Kind == "leaf" {
		if ref.CertificatePath != h.Review.SealedLeafSource.Path || ref.PreviousDER != pin {
			return false
		}
		measured, ok := sealedPublicCertificate(h.Review.SealedLeafSource)
		return ok && measured.Equal(leaf)
	}
	if ref.Kind != "issuer" || ref.PreviousDER != bytesDigest(issuer.Raw) ||
		ref.CertificatePath != h.Review.SealedIssuerSource.Path {
		return false
	}
	measured, ok := sealedPublicCertificate(h.Review.SealedIssuerSource)
	return ok && measured.Equal(issuer)
}

type heldGatewayPlan struct {
	Controller     string                             `json:"controller"`
	Gateway        string                             `json:"gateway_client_leaf"`
	Allocator      string                             `json:"allocator_client_leaf"`
	Operator       string                             `json:"operator_client_leaf"`
	Writer         string                             `json:"writer_server_leaf"`
	Server         string                             `json:"gateway_original_server_leaf_sha256"`
	ManagedReader  string                             `json:"managed_stock_reader_pin"`
	WriterEndpoint string                             `json:"writer_endpoint_prospective"`
	Status         string                             `json:"status"`
	Missing        []string                           `json:"missing_activation_fields"`
	Pools          map[string]heldGatewayPool         `json:"pools"`
	AllocatorLoop  heldGatewayAllocator               `json:"allocator_loop"`
	Authorities    []admission.StockProviderAuthority `json:"stock_provider_scopes"`
	TestScope      []heldGatewayScope                 `json:"test_scope"`
}
type heldGatewayScope struct {
	Label       string `json:"label"`
	Max         int    `json:"max_runners"`
	Min         int    `json:"min_idle_runners"`
	Repo        int64  `json:"repo_numeric_id"`
	UUID        string `json:"repository_uuid"`
	WorkflowID  int64  `json:"workflow_id"`
	WorkflowRef string `json:"workflow_ref"`
}
type heldGatewayPool struct {
	Host        string   `json:"host"`
	CPU         int64    `json:"cpu_millis"`
	RAM         int64    `json:"ram_mib"`
	Flavor      string   `json:"flavor"`
	Image       string   `json:"image"`
	Fingerprint string   `json:"image_fingerprint"`
	Profiles    []string `json:"profiles"`
	Type        string   `json:"type"`
	Arch        string   `json:"arch"`
}
type heldGatewayAllocator struct {
	Repositories []string `json:"repository_ids"`
	Interval     int      `json:"interval_seconds"`
	TTL          int      `json:"grant_ttl_seconds"`
}
type stagedGatewayPlan struct {
	Controller    string                             `json:"controller"`
	Listen        string                             `json:"listen"`
	Pools         map[string]heldGatewayPool         `json:"pools"`
	AllocatorLoop heldGatewayAllocator               `json:"allocator_loop"`
	Authorities   []admission.StockProviderAuthority `json:"stock_provider_scopes"`
	Writer        struct {
		Endpoint           string               `json:"endpoint"`
		RelayTLSServerName string               `json:"relay_tls_server_name,omitempty"`
		Lineage            string               `json:"expected_lineage_id"`
		Qualification      string               `json:"expected_qualification_id"`
		Generation         uint64               `json:"expected_generation"`
		Server             string               `json:"server_leaf_fingerprint"`
		Pools              []string             `json:"guarded_dir_lane_pools"`
		GatewayTLS         securefiles.TLSFiles `json:"gateway_tls"`
		AllocatorTLS       securefiles.TLSFiles `json:"allocator_tls"`
	} `json:"active_tier1_writer"`
	Garm struct {
		Proxy     bool                 `json:"managed_proxy"`
		Endpoint  string               `json:"endpoint"`
		ServerKey string               `json:"proxy_server_key_pin"`
		TLS       securefiles.TLSFiles `json:"tls"`
		Providers []string             `json:"providers"`
	} `json:"garm"`
	ServerTLS                     securefiles.TLSFiles `json:"server_tls"`
	ProviderFingerprints          []string             `json:"provider_fingerprints,omitempty"`
	ProviderInspectionFingerprint string               `json:"provider_inspection_fingerprint,omitempty"`
	SourceFingerprints            []string             `json:"source_fingerprints,omitempty"`
}

func strictHeldDocument(raw []byte, dest any) (any, bool) {
	// roleDocument refuses duplicate/case-fold duplicate keys, arbitrary
	// trailing values, non-object roots and oversized nesting.
	doc, e := roleDocument(raw, nil)
	if e != nil {
		return nil, false
	}
	if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), dest, 1<<20) != nil {
		return nil, false
	}
	return doc, true
}
func exactAuthoritySet(spec admission.Tier1ActivationSpec, scopes []admission.StockProviderAuthority) bool {
	if len(scopes) != 2 {
		return false
	}
	seen := map[string]bool{}
	for _, a := range scopes {
		b, ok := spec.PendingBirthScope(a.PoolID)
		if !ok || seen[a.PoolID] || a != b.Authority {
			return false
		}
		seen[a.PoolID] = true
	}
	return true
}
func pinFor(p admission.DIRRenewalPlan, role string) admission.RenewalPin {
	for _, v := range p.Pins {
		if v.Role == role {
			return v
		}
	}
	return admission.RenewalPin{}
}
func (c renewalConfig) checkHeldGatewayFiles(previous, installed []byte, p admission.DIRRenewalPlan) bool {
	h := c.PostTerminalHeldGateway
	if h == nil || p.PostTerminalHeldGateway == nil || !reflect.DeepEqual(h.Review, *p.PostTerminalHeldGateway) ||
		bytesDigest(previous) != h.Review.HeldPlanSHA256 || bytesDigest(installed) != h.Review.SuccessorConfigSHA256 {
		return false
	}
	var old heldGatewayPlan
	_, ok := strictHeldDocument(previous, &old)
	if !ok {
		return false
	}
	var next stagedGatewayPlan
	doc, ok := strictHeldDocument(installed, &next)
	if !ok {
		return false
	}
	writer, e := securefiles.Read(c.Files["writer"].Previous, 1<<20)
	if e != nil {
		return false
	}
	writerDoc, e := roleDocument(writer, nil)
	if e != nil {
		return false
	}
	writerPin, ok := sourceValue(writerDoc, "/garm/proxy_server_key_pin")
	listen, listenOK := sourceValue(writerDoc, "/listen")
	if !ok || writerPin != old.ManagedReader || !listenOK || "https://"+listen != old.WriterEndpoint {
		return false
	}
	return c.checkSealedGatewayReceipt(p) && c.checkHeldGatewayTransition(old, next, doc, p)
}
func (c renewalConfig) checkSealedGatewayReceipt(p admission.DIRRenewalPlan) bool {
	r := p.PostTerminalHeldGateway
	if r == nil {
		return false
	}
	raw, e := securefiles.Read(c.Files["sealed-stock-gateway"].Previous, 1<<20)
	if e != nil || bytesDigest(raw) != r.SealedStockReceiptSHA256 {
		return false
	}
	if _, e = roleDocument(raw, nil); e != nil {
		return false
	}
	var receipt struct {
		Stage struct {
			Names                   []string
			RoleLeafPins            map[string]string
			GatewayServerLeafSHA256 string
			Sealed                  map[string]json.RawMessage
		}
	}
	if json.Unmarshal(raw, &receipt) != nil || len(receipt.Stage.Names) != 2 || len(receipt.Stage.RoleLeafPins) != 4 || len(receipt.Stage.Sealed) == 0 ||
		receipt.Stage.GatewayServerLeafSHA256 != pinFor(p, "external-server/managed-gateway-stock").Previous {
		return false
	}
	for _, b := range p.Original.Spec.BirthScopes {
		name := b.Authority.ProviderName
		stock := pinFor(p, "provider/"+b.Scope.PoolID)
		maintenance := pinFor(p, "external-client/stock-maintenance-"+name)
		if !slices.Contains(receipt.Stage.Names, name) ||
			receipt.Stage.RoleLeafPins[name+"-stock"] != stock.Previous ||
			receipt.Stage.RoleLeafPins[name+"-maintenance"] != maintenance.Previous ||
			stock.Previous != stock.Installed || stock.PreviousCA != stock.InstalledCA || maintenance.Previous != maintenance.Installed || maintenance.PreviousCA != maintenance.InstalledCA {
			return false
		}
	}
	return true
}

// The historical custody manifest is evidence, not an executable service
// config. It must remain byte-identical; its original DERs must not be rewritten
// to reflect a new generation. Only this reserved alias, backed by exact signed
// role-source bindings and the genuine retained reader role, has this treatment.
func (c renewalConfig) checkHeldCentralCustodyManifest(previous, installed []byte, p admission.DIRRenewalPlan) bool {
	if !bytes.Equal(previous, installed) || p.PostTerminalHeldGateway == nil {
		return false
	}
	doc, e := roleDocument(previous, nil)
	if e != nil {
		return false
	}
	content := bytesDigest(previous)
	reader := ""
	for _, ref := range p.PostTerminalHeldGateway.TLSReferences {
		if ref.Field == "/garm/tls/certificate" {
			reader = ref.Role
		}
	}
	if reader == "" || !c.checkRetainedGatewayReader(p, reader) {
		return false
	}
	seen := map[string]bool{}
	for _, ref := range p.PostTerminalRoleSources {
		if ref.SnapshotAlias != "central-held" {
			continue
		}
		if ref.ConfigSHA256 != content || ref.Reference != "" || !roleSourceValue(doc, ref) ||
			!strings.HasPrefix(ref.ConfigField, "/roles/") || !(strings.HasSuffix(ref.ConfigField, "/tls/certificate") || strings.HasSuffix(ref.ConfigField, "/tls/ca")) {
			return false
		}
		seen[ref.Role+"/"+ref.Kind] = true
	}
	return seen[reader+"/leaf"] && seen[reader+"/issuer"] && c.checkOmittedCentralHeldRoles(doc, content, p)
}

// The managed_stock_reader_pin in the historical held recipe is the
// managed proxy *server SPKI*, not the separately held gateway client.
// Bind the reader to its genuine historical role PEM references and DER.
func (c renewalConfig) checkRetainedGatewayReader(p admission.DIRRenewalPlan, role string) bool {
	const base = "/roles/gateway/gateway-stock-reader"
	pin := pinFor(p, role)
	seen := map[string]bool{}
	for _, ref := range p.PostTerminalRoleSources {
		if ref.Role != role || ref.Reference != "" {
			continue
		}
		field := base + "/tls/certificate"
		if ref.Kind == "issuer" {
			field = base + "/tls/ca"
		}
		if ref.ConfigField != field {
			continue
		}
		raw, e := securefiles.Read(c.Files[ref.SnapshotAlias].Previous, 1<<20)
		if e != nil || bytesDigest(raw) != ref.ConfigSHA256 {
			return false
		}
		doc, e := roleDocument(raw, nil)
		if e != nil || !roleSourceValue(doc, ref) {
			return false
		}
		leaf, ok := sourceValue(doc, base+"/leaf_sha256")
		spki, ok2 := sourceValue(doc, base+"/spki_sha256")
		if !ok || !ok2 || leaf != pin.Previous || spki != pin.LeafKey {
			return false
		}
		seen[ref.Kind] = true
	}
	return seen["leaf"] && seen["issuer"]
}

func (c renewalConfig) checkHeldGatewayTransition(old heldGatewayPlan, next stagedGatewayPlan, doc any, p admission.DIRRenewalPlan) bool {
	r := p.PostTerminalHeldGateway
	if r == nil {
		return false
	}
	spec := p.Original.Spec
	oldServer := pinFor(p, "external-server/managed-gateway-stock")
	if old.Status != "HELD, not executable gateway configuration" || !slices.Equal(old.Missing, []string{
		"expected_lineage_id: independent ledger observation", "expected_qualification_id: independently reviewed activation result", "expected_generation: actual active writer readback", "post-restart route listener: fresh reviewed exact generation",
	}) || old.Controller != spec.ControllerID || old.Writer != spec.WriterAuthorityID || old.Gateway != spec.GatewayClientLeaf ||
		old.Allocator != spec.AllocatorClientLeaf || old.Operator != spec.OperatorClientLeaf || old.Server != oldServer.Previous || old.Server != oldServer.Installed || oldServer.PreviousCA != oldServer.InstalledCA || old.ManagedReader != r.ManagedStockServerSPKI ||
		!exactAuthoritySet(spec, old.Authorities) || !exactAuthoritySet(p.Next, next.Authorities) ||
		next.Controller != spec.ControllerID || next.Writer.Lineage != p.Next.LineageID || next.Writer.Qualification != p.Next.QualificationID ||
		next.Writer.Generation != p.NextGeneration || next.Writer.Generation != 2 || next.Writer.Server != p.Next.WriterAuthorityID ||
		old.WriterEndpoint != r.OriginalWriterEndpoint || next.Writer.Endpoint != r.WriterRelayEndpoint || next.Writer.RelayTLSServerName != r.WriterRelayTLSServerName || len(old.Pools) != 2 || len(next.Writer.Pools) != 2 || len(old.TestScope) != 2 ||
		!reflect.DeepEqual(old.Pools, next.Pools) || !reflect.DeepEqual(old.AllocatorLoop, next.AllocatorLoop) ||
		len(old.AllocatorLoop.Repositories) != 2 || old.AllocatorLoop.Interval < 60 || old.AllocatorLoop.Interval > 3600 || old.AllocatorLoop.TTL < 60 || old.AllocatorLoop.TTL > 3600 ||
		!next.Garm.Proxy || next.Garm.Endpoint != r.ManagedStockEndpoint || next.Listen != r.NativeListen || len(next.Garm.Providers) != 2 {
		return false
	}
	for _, endpoint := range []string{next.Writer.Endpoint, next.Garm.Endpoint} {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
	}
	host, _, e := net.SplitHostPort(next.Listen)
	if ip := net.ParseIP(host); e != nil || ip == nil || !ip.IsLoopback() {
		return false
	}
	for _, b := range spec.BirthScopes {
		sc := b.Scope
		pool, ok := old.Pools[sc.PoolID]
		if !ok || pool.Host != sc.Host || pool.CPU != b.Resources.CPU || pool.RAM != b.Resources.RAM || pool.Flavor != b.Execution.Flavor || pool.Image != b.Execution.Image ||
			pool.Fingerprint != b.Execution.Fingerprint || !slices.Equal(pool.Profiles, b.Execution.Profiles) || pool.Type != b.Execution.Type || pool.Arch != b.Execution.Arch ||
			!slices.Contains(old.AllocatorLoop.Repositories, sc.RepositoryID) || !slices.Contains(next.Garm.Providers, b.Authority.ProviderName) || !slices.Contains(next.Writer.Pools, sc.PoolID) {
			return false
		}
		matches := 0
		for _, t := range old.TestScope {
			if t.UUID == sc.RepositoryID && t.Repo == sc.RepositoryNumericID && t.Label != "" && t.WorkflowID > 0 && t.WorkflowRef != "" && t.Max == 1 && t.Min == 0 {
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	if old.TestScope[0].Label == old.TestScope[1].Label || old.TestScope[0].WorkflowID == old.TestScope[1].WorkflowID {
		return false
	}
	// Match every actual future TLS public reference against the exact
	// reviewed runtime namespace path and staged PEM pair. No key is read.
	for _, ref := range r.TLSReferences {
		value, ok := sourceValue(doc, ref.Field)
		if !ok || value != ref.ConfigPath {
			return false
		}
		pin := pinFor(p, ref.Role)
		cert, ok := c.certificate(ref.Role)
		if !ok {
			return false
		}
		path, digest := cert.Installed, pin.Installed
		if ref.Kind == "issuer" {
			path, digest = cert.InstalledCA, pin.InstalledCA
		}
		if path != ref.StagedPublicPEM || digest == "" {
			return false
		}
		measured, ok := publicCertificate(path)
		if !ok || bytesDigest(measured.Raw) != digest {
			return false
		}
		if ref.Field == "/garm/tls/certificate" && !c.checkRetainedGatewayReader(p, ref.Role) {
			return false
		}

	}
	seenTLS := map[string]bool{}
	for _, tls := range []securefiles.TLSFiles{next.ServerTLS, next.Writer.GatewayTLS, next.Writer.AllocatorTLS, next.Garm.TLS} {
		if !strings.HasPrefix(tls.Key, "/run/controlplane/config/") || filepath.Clean(tls.Key) != tls.Key || strings.ContainsRune(tls.Key, 0) || tls.Key == tls.CA || tls.Key == tls.Certificate || seenTLS[tls.Key] || seenTLS[tls.Certificate] {
			return false
		}
		seenTLS[tls.Key] = true
		seenTLS[tls.Certificate] = true
	}
	// The stage may not create new provider or source authority. If the
	// existing native config needs extra identities, hold for exact review.
	if len(next.ProviderFingerprints) != 0 || next.ProviderInspectionFingerprint != "" || len(next.SourceFingerprints) != 0 {
		return false
	}
	// The managed proxy server key is independently reviewed, distinct from
	// the retained reader leaf and sealed gateway server.
	if next.Garm.ServerKey != r.ManagedStockServerSPKI || pinFor(p, r.ManagedStockServerRole).LeafKey != r.ManagedStockServerSPKI {
		return false
	}
	direct, e := url.Parse(old.WriterEndpoint)
	if e != nil || direct.Scheme != "https" || old.WriterEndpoint != "https://"+direct.Host || direct.Port() != "9440" || direct.Hostname() != next.Writer.RelayTLSServerName || next.Writer.RelayTLSServerName == "" {
		return false
	}
	if (tier1writer.ClientConfig{Endpoint: next.Writer.Endpoint, RelayTLSServerName: next.Writer.RelayTLSServerName,
		ServerLeafFingerprint: next.Writer.Server, ExpectedLineageID: next.Writer.Lineage, ExpectedGeneration: next.Writer.Generation}).ValidateRelayTLSName() != nil {
		return false
	}
	if _, e := os.Lstat(filepath.Join(r.ConfigDirectory, "gateway.json")); !os.IsNotExist(e) {
		return false
	}
	return true
}
