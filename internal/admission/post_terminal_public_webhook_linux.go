//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pilotingress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// PublicWebhookRenewalRole is deliberately a single historical transport
// identity. It is not a private issuer/leaf role and never becomes a writer
// principal. The existing RenewalPin CA fields describe its retained public
// trust anchor only when this typed evidence is present.
const PublicWebhookRenewalRole = "external-server/managed-route-webhook"

// All inputs are independently measured, owner-only copies of public
// evidence. The original reviewer must check actual physical system trust,
// the actual configuration and exact retained or staged successor bundle before signing.
type PublicWebhookChainInput struct {
	OriginalSuccessorReceipt string `json:"original_successor_receipt"`
	OriginalRouteReview      string `json:"original_route_review"`
	OriginalRouteSignature   string `json:"original_route_signature"`
	OriginalWebhookEvidence  string `json:"original_webhook_evidence"`
	OriginalRouteCABundle    string `json:"original_route_ca_bundle"`
	OriginalRouteCertificate string `json:"original_route_certificate"`
	SourceHost               string `json:"source_host"`
	SourceCertificatePath    string `json:"source_certificate_path"`
	SystemTrustRootPath      string `json:"system_trust_root_path"`
}

// Carry the actual public bytes, not just asserted certificate digests. The
// two native offline signers can verify without consulting the operator's
// filesystem or ambient CA store. No online fetch or new root is authorized.
// An optional successor carries a separately reviewed same-key chain.
type PostTerminalPublicWebhookChain struct {
	OriginalSuccessorReceipt []byte                       `json:"original_successor_receipt"`
	OriginalRouteReview      []byte                       `json:"original_route_review"`
	OriginalRouteSignature   []byte                       `json:"original_route_signature"`
	OriginalWebhookEvidence  []byte                       `json:"original_webhook_evidence"`
	OriginalRouteCABundle    []byte                       `json:"original_route_ca_bundle"`
	OriginalBundle           []byte                       `json:"original_bundle"`
	Root                     []byte                       `json:"root"`
	SourceHost               string                       `json:"source_host"`
	SourceCertificatePath    string                       `json:"source_certificate_path"`
	SystemTrustRootPath      string                       `json:"system_trust_root_path"`
	PreviousConfigSHA256     string                       `json:"previous_config_sha256"`
	InstalledConfigSHA256    string                       `json:"installed_config_sha256"`
	Successor                *PublicWebhookSuccessorChain `json:"successor,omitempty"`
}

// PublicWebhookSuccessorChain is a candidate replacement, not a grant to
// install or start a listener. Its exact bytes and horizon are signed in the
// independent held review and again in the full native plan.
type PublicWebhookSuccessorChain struct {
	Bundle       []byte    `json:"bundle"`
	ValidThrough time.Time `json:"valid_through"`
}

type publicRouteGeneration struct {
	StockID, ControllerUUID, Namespace, NetworkID string
	BootID, PassthroughGeneration                 string
	NamespaceDev, NamespaceInode                  uint64
	PIDs                                          [3]int
	Starts                                        [3]uint64
}
type publicRouteReview struct {
	Version                       string                `json:"version"`
	Generation                    publicRouteGeneration `json:"generation"`
	MetadataURL                   string                `json:"metadata_url"`
	CallbackURL                   string                `json:"callback_url"`
	WebhookURL                    string                `json:"webhook_url"`
	AgentURL                      string                `json:"agent_url"`
	ProtectedRunnerAgentUnused    bool                  `json:"protected_runner_agent_unused"`
	CABundleSHA256                string                `json:"ca_bundle_sha256"`
	RouteLeafSHA256               map[string]string     `json:"route_leaf_sha256"`
	ReachabilityEvidenceSHA256    map[string]string     `json:"reachability_evidence_sha256"`
	FreshEmptyStockEvidenceSHA256 string                `json:"fresh_empty_stock_evidence_sha256"`
	IssuedAt, ExpiresAt           time.Time
}
type publicRouteEvidence struct {
	Version              string                `json:"version"`
	Role                 string                `json:"role"`
	Generation           publicRouteGeneration `json:"generation"`
	URL                  string                `json:"url"`
	LeafSHA256           string                `json:"leaf_sha256"`
	EndpointReached      bool                  `json:"endpoint_reached"`
	AdminSurfaceExcluded bool                  `json:"admin_surface_excluded"`
	PrivateOnly          bool                  `json:"private_only"`
	HMACOnly             bool                  `json:"hmac_only"`
	ObservedAt           time.Time             `json:"observed_at"`
}

// Native historical review and webhook observation were emitted by
// json.Marshal. Comparing exact canonical bytes rejects missing, duplicate,
// unknown or case-folded fields, and cannot reinterpret a signed document.
func canonicalPublicReview(raw []byte, target any) bool {
	if len(raw) == 0 || len(raw) > 16384 || json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, e := json.Marshal(target)
	return e == nil && bytes.Equal(encoded, raw)
}

// The independent route observer need not use Go's JSON field ordering.
// Its actual raw bytes remain authenticated by the historical signature.
func exactPublicRouteEvidence(raw []byte, target *publicRouteEvidence) bool {
	if len(raw) == 0 || len(raw) > 16384 || !pilotingress.UniqueJSONObject(raw) || json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, e := json.Marshal(target)
	if e != nil {
		return false
	}
	var actual, canonical any
	return json.Unmarshal(raw, &actual) == nil && json.Unmarshal(encoded, &canonical) == nil && reflect.DeepEqual(actual, canonical)
}

var webhookDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func publicWebhookHostname(raw string) (string, bool) {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00\\%") {
		return "", false
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Path != "/webhooks" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != raw {
		return "", false
	}
	host := u.Hostname()
	// A public DNS or canonical globally reachable IPv4 webhook is distinct
	// from the independently pinned private metadata/callback routes.
	if ip, e := netip.ParseAddr(host); e == nil {
		if !ip.Is4() || ip.String() != host || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			return "", false
		}
	} else {
		if host != strings.ToLower(host) || !strings.Contains(host, ".") || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
			return "", false
		}
		for _, label := range strings.Split(host, ".") {
			if !webhookDNSLabel.MatchString(label) {
				return "", false
			}
		}
	}
	port := u.Port()
	if port == "" {
		return host, u.Host == host
	}
	n, e := strconv.Atoi(port)
	return host, e == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port && u.Host == net.JoinHostPort(host, port)
}

func publicCerts(raw []byte, max int) ([]*x509.Certificate, bool) {
	if len(raw) == 0 || len(raw) > 64<<10 || max <= 0 {
		return nil, false
	}
	var certs []*x509.Certificate
	seen := map[string]bool{}
	rest := bytes.TrimSpace(raw)
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(certs) >= max {
			return nil, false
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || seen[evidenceDigest(block.Bytes)] {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		seen[evidenceDigest(block.Bytes)] = true
		certs = append(certs, cert)
		rest = bytes.TrimSpace(tail)
	}
	return certs, len(certs) > 0 && bytes.Count(raw, []byte("-----BEGIN ")) == len(certs)
}

func measuredPublicPath(path string) bool {
	return len(path) < 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func (r PostTerminalPublicWebhookChain) historicalReview(p DIRRenewalPlan, now time.Time) (publicRouteReview, bool) {
	var review publicRouteReview
	old := p.PostTerminal
	if old == nil || old.GatewaySuccessorExclusion == nil || old.GatewaySuccessorExclusionRelease == nil ||
		old.GatewaySuccessorExclusionRelease.Outcome != "completed" ||
		!ValidateGatewaySuccessorExclusionRelease(*old.GatewaySuccessorExclusion, *old.GatewaySuccessorExclusionRelease) ||
		len(r.OriginalSuccessorReceipt) == 0 || len(r.OriginalSuccessorReceipt) > 1<<20 ||
		evidenceDigest(r.OriginalSuccessorReceipt) != old.GatewaySuccessorExclusionRelease.ReceiptSHA256 {
		return review, false
	}
	// This portable native successor receipt is already authenticated via
	// the exact byte digest bound by the durable signed exclusion release.
	// Read only the needed projection; no caller-provided historical hash.
	var receipt struct {
		Observation struct {
			PlanSHA256 string
			Original   struct {
				Initial    string                `json:"initial_review_sha256"`
				Generation publicRouteGeneration `json:"generation"`
				LineageID  string
			}
		}
		CompletedAt time.Time
	}
	if json.Unmarshal(r.OriginalSuccessorReceipt, &receipt) != nil ||
		receipt.Observation.PlanSHA256 != old.GatewaySuccessorExclusion.PlanSHA256 ||
		receipt.Observation.Original.LineageID != old.LineageID ||
		receipt.Observation.Original.Generation.ControllerUUID != old.ControllerID ||
		receipt.CompletedAt.IsZero() || receipt.CompletedAt.After(old.GatewaySuccessorExclusionRelease.ReleasedAt) ||
		receipt.Observation.Original.Initial != evidenceDigest(r.OriginalRouteReview) {
		return review, false
	}
	key, err := hex.DecodeString(old.GatewaySuccessorExclusion.ReviewPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || len(r.OriginalRouteSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(key), r.OriginalRouteReview, r.OriginalRouteSignature) ||
		!canonicalPublicReview(r.OriginalRouteReview, &review) || review.Version != "managed-stock-controller-urls-review/v1" ||
		review.Generation.ControllerUUID != old.ControllerID ||
		review.Generation.StockID != receipt.Observation.Original.Generation.StockID ||
		review.Generation.NetworkID != receipt.Observation.Original.Generation.NetworkID ||
		!review.ProtectedRunnerAgentUnused || review.AgentURL != "https://127.0.0.1:9998" ||
		review.IssuedAt.IsZero() || !review.ExpiresAt.After(review.IssuedAt) || review.ExpiresAt.Sub(review.IssuedAt) > 24*time.Hour ||
		review.IssuedAt.After(receipt.CompletedAt) || review.IssuedAt.After(now) ||
		review.CABundleSHA256 != evidenceDigest(r.OriginalRouteCABundle) || !nonZeroDigest(review.FreshEmptyStockEvidenceSHA256) ||
		len(review.RouteLeafSHA256) != 3 || len(review.ReachabilityEvidenceSHA256) != 3 {
		return review, false
	}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		if !nonZeroDigest(review.RouteLeafSHA256[role]) || !nonZeroDigest(review.ReachabilityEvidenceSHA256[role]) {
			return review, false
		}
	}
	if review.RouteLeafSHA256["webhook"] == review.RouteLeafSHA256["metadata"] || review.RouteLeafSHA256["webhook"] == review.RouteLeafSHA256["callback"] {
		return review, false
	}
	var e publicRouteEvidence
	if !exactPublicRouteEvidence(r.OriginalWebhookEvidence, &e) || evidenceDigest(r.OriginalWebhookEvidence) != review.ReachabilityEvidenceSHA256["webhook"] ||
		e.Version != "managed-stock-route-evidence/v1" || e.Role != "webhook" || e.Generation != review.Generation ||
		e.URL != review.WebhookURL || e.LeafSHA256 != review.RouteLeafSHA256["webhook"] || !e.EndpointReached ||
		!e.AdminSurfaceExcluded || e.PrivateOnly || !e.HMACOnly || e.ObservedAt.IsZero() || e.ObservedAt.After(review.IssuedAt) ||
		review.IssuedAt.Sub(e.ObservedAt) > time.Hour {
		return review, false
	}
	return review, true
}

// CurrentBundle returns the exact ordered public certificate bytes to be
// compared with the actual configured file and live peer chain. It never
// returns a TLS key and does not grant any authority by itself.
func (r PostTerminalPublicWebhookChain) CurrentBundle() []byte {
	if r.Successor != nil {
		return bytes.Clone(r.Successor.Bundle)
	}
	return bytes.Clone(r.OriginalBundle)
}

// SuccessorReviewDigest binds the complete historic proof, same route,
// reviewed physical paths, original and successor bytes, root, config
// digests and explicit lifetime horizon. The held reviewer signs this
// digest before the native plan, not a caller-asserted leaf fingerprint.
func (r PostTerminalPublicWebhookChain) SuccessorReviewDigest() string {
	if r.Successor == nil {
		return ""
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return evidenceDigest(raw)
}

// exactPublicChain validates the presented ordered chain without alternate
// paths or ambient trust. Historic and current chains have independent
// clocks but must both terminate at the originally approved exact root.
func exactPublicChain(chain []*x509.Certificate, root *x509.Certificate, host string, times ...time.Time) (time.Time, bool) {
	if len(chain) == 0 || chain[0].IsCA || len(times) == 0 {
		return time.Time{}, false
	}
	intermediates, roots := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	validUntil := root.NotAfter
	for i, cert := range chain {
		parent := root
		if i+1 < len(chain) {
			parent = chain[i+1]
		}
		if i > 0 {
			if !cert.IsCA || cert.Equal(root) {
				return time.Time{}, false
			}
			intermediates.AddCert(cert)
		}
		if !bytes.Equal(cert.RawIssuer, parent.RawSubject) || cert.CheckSignatureFrom(parent) != nil {
			return time.Time{}, false
		}
		if cert.NotAfter.Before(validUntil) {
			validUntil = cert.NotAfter
		}
		for _, at := range times {
			if at.Before(cert.NotBefore) || !at.Before(cert.NotAfter) {
				return time.Time{}, false
			}
		}
	}
	for _, at := range times {
		if at.Before(root.NotBefore) || !at.Before(validUntil) {
			return time.Time{}, false
		}
		verified, e := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: at})
		exact := false
		for _, candidate := range verified {
			if len(candidate) != len(chain)+1 || !candidate[len(chain)].Equal(root) {
				continue
			}
			match := true
			for i := range chain {
				match = match && candidate[i].Equal(chain[i])
			}
			exact = exact || match
		}
		if e != nil || !exact {
			return time.Time{}, false
		}
	}
	return validUntil.UTC(), true
}

// Preserve the exact SAN extension, including criticality and every identity,
// rather than merely matching one hostname while silently expanding scope.
func samePublicWebhookSAN(old, next *x509.Certificate) bool {
	var previous, installed []byte
	var previousCritical, installedCritical bool
	for _, e := range old.Extensions {
		if e.Id.String() == "2.5.29.17" {
			previous, previousCritical = e.Value, e.Critical
		}
	}
	for _, e := range next.Extensions {
		if e.Id.String() == "2.5.29.17" {
			installed, installedCritical = e.Value, e.Critical
		}
	}
	return len(previous) > 0 && previousCritical == installedCritical && bytes.Equal(previous, installed)
}

func (r PostTerminalPublicWebhookChain) pin(p DIRRenewalPlan, now time.Time) (RenewalPin, bool) {
	var pin RenewalPin
	if p.PostTerminalValidThrough == nil || !p.PostTerminalValidThrough.After(now) ||
		!bindingName(r.SourceHost) || !measuredPublicPath(r.SourceCertificatePath) ||
		!measuredPublicPath(r.SystemTrustRootPath) ||
		(!strings.HasPrefix(r.SystemTrustRootPath, "/usr/share/ca-certificates/") || !strings.HasSuffix(r.SystemTrustRootPath, ".crt")) ||
		!nonZeroDigest(r.PreviousConfigSHA256) || !nonZeroDigest(r.InstalledConfigSHA256) {
		return pin, false
	}
	review, ok := r.historicalReview(p, now)
	host, routeOK := publicWebhookHostname(review.WebhookURL)
	if !ok || !routeOK {
		return pin, false
	}
	old, oldOK := publicCerts(r.OriginalBundle, 8)
	anchors, caOK := publicCerts(r.OriginalRouteCABundle, 64)
	rootCerts, rootOK := publicCerts(r.Root, 1)
	if !oldOK || !caOK || !rootOK || len(rootCerts) != 1 || old[0].IsCA ||
		evidenceDigest(old[0].Raw) != review.RouteLeafSHA256["webhook"] {
		return pin, false
	}
	root := rootCerts[0]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return pin, false
	}
	rootApproved := false
	for _, ca := range anchors {
		if !ca.IsCA {
			return pin, false
		}
		rootApproved = rootApproved || bytes.Equal(ca.Raw, root.Raw)
	}
	if !rootApproved {
		return pin, false
	}
	// Signature/release verification is historical. In particular, an
	// expired historical leaf must not be required to validate today, nor
	// may a newly issued certificate substitute for that historical proof.
	var observation publicRouteEvidence
	if !exactPublicRouteEvidence(r.OriginalWebhookEvidence, &observation) {
		return pin, false
	}
	if _, ok = exactPublicChain(old, root, host, observation.ObservedAt, review.IssuedAt); !ok {
		return pin, false
	}
	current := old
	if r.Successor != nil {
		current, ok = publicCerts(r.Successor.Bundle, 8)
		if !ok || !r.Successor.ValidThrough.Equal(*p.PostTerminalValidThrough) ||
			current[0].Equal(old[0]) || !bytes.Equal(current[0].RawSubjectPublicKeyInfo, old[0].RawSubjectPublicKeyInfo) ||
			!samePublicWebhookSAN(old[0], current[0]) || !current[0].NotAfter.After(old[0].NotAfter) ||
			current[0].NotBefore.Before(old[0].NotBefore) {
			return pin, false
		}
	}
	validUntil, ok := exactPublicChain(current, root, host, now, *p.PostTerminalValidThrough)
	if !ok {
		return pin, false
	}
	anchor := evidenceDigest(root.Raw)
	leafKey, anchorKey := renewalKeyDigest(old[0].PublicKey), renewalKeyDigest(root.PublicKey)
	if leafKey == anchorKey || !nonZeroDigest(leafKey) || !nonZeroDigest(anchorKey) {
		return pin, false
	}
	return RenewalPin{Role: PublicWebhookRenewalRole, Previous: evidenceDigest(old[0].Raw), Installed: evidenceDigest(current[0].Raw),
		PreviousCA: anchor, InstalledCA: anchor, PreviousCAKey: anchorKey, InstalledCAKey: anchorKey, LeafKey: leafKey, ValidUntil: validUntil}, true
}

// VerifyPublicWebhookSuccessorReview is used by the independent held-review
// signer before creating the signature. It validates staged public material
// and the authentic historical route, not physical observation assertions.
// The original reviewer must independently inspect the actual staging.
func VerifyPublicWebhookSuccessorReview(r PostTerminalPublicWebhookChain, prior ProspectivePilotProof, now time.Time) bool {
	if r.Successor == nil || !r.Successor.ValidThrough.After(now.Add(24*time.Hour)) ||
		r.Successor.ValidThrough.After(now.Add(30*24*time.Hour)) {
		return false
	}
	p := DIRRenewalPlan{PostTerminal: &prior, PostTerminalValidThrough: &r.Successor.ValidThrough}
	_, ok := r.pin(p, now)
	return ok
}

func (r PostTerminalPublicWebhookChain) successorReviewBound(p DIRRenewalPlan) bool {
	if r.Successor == nil {
		return p.PostTerminalHeldGateway == nil || p.PostTerminalHeldGateway.PublicWebhookSuccessorSHA256 == ""
	}
	return p.PostTerminalHeldGateway != nil &&
		p.PostTerminalHeldGateway.PublicWebhookSuccessorSHA256 == r.SuccessorReviewDigest()
}

// Inspect actual old/current config paths, staged public certificate bytes
// and historical cryptographic anchors before planning or
// applying. Never infer public trust from a private role/CA filename.
func inspectPublicWebhook(req DIRRenewalRequest, p DIRRenewalPlan, cert RenewalCertificate, now time.Time) (RenewalPin, *PostTerminalPublicWebhookChain, error) {
	pin, r, err := readPublicWebhook(req, p, cert, now)
	if err != nil || !r.successorReviewBound(p) {
		return RenewalPin{}, nil, ErrRenewal
	}
	return pin, r, nil
}

// ReadPublicWebhookSuccessorReview prepares a public-only, stage-only review
// packet from the exact requested snapshots, without opening a native ledger,
// signing anything, changing files or claiming that a live listener exists.
func ReadPublicWebhookSuccessorReview(req DIRRenewalRequest, now time.Time) (*PostTerminalPublicWebhookChain, error) {
	if req.PostTerminal == nil || req.PostTerminalValidThrough == nil {
		return nil, ErrRenewal
	}
	floor := req.PostTerminalValidThrough.UTC()
	p := DIRRenewalPlan{PostTerminal: req.PostTerminal, PostTerminalValidThrough: &floor}
	var cert RenewalCertificate
	for _, c := range req.Certificates {
		if c.Role == PublicWebhookRenewalRole {
			if cert.Role != "" {
				return nil, ErrRenewal
			}
			cert = c
		}
	}
	_, r, err := readPublicWebhook(req, p, cert, now)
	if err != nil || !VerifyPublicWebhookSuccessorReview(*r, *req.PostTerminal, now) {
		return nil, ErrRenewal
	}
	return r, nil
}

func readPublicWebhook(req DIRRenewalRequest, p DIRRenewalPlan, cert RenewalCertificate, now time.Time) (RenewalPin, *PostTerminalPublicWebhookChain, error) {
	in := req.PostTerminalPublicWebhook
	if in == nil || p.PostTerminal == nil || cert.Role != PublicWebhookRenewalRole || len(req.PostTerminalTrustAnchors) != 1 {
		return RenewalPin{}, nil, ErrRenewal
	}
	a := req.PostTerminalTrustAnchors[0]
	r := &PostTerminalPublicWebhookChain{
		SourceHost: in.SourceHost, SourceCertificatePath: in.SourceCertificatePath, SystemTrustRootPath: in.SystemTrustRootPath,
	}
	read := func(path string, limit int64, dst *[]byte) bool {
		raw, e := securefiles.Read(path, limit)
		if e != nil {
			return false
		}
		*dst = raw
		return true
	}
	var installed, installedRoot, oldConfig, nextConfig, historicalBundle []byte
	if !read(in.OriginalSuccessorReceipt, 1<<20, &r.OriginalSuccessorReceipt) ||
		!read(in.OriginalRouteReview, 16384, &r.OriginalRouteReview) ||
		!read(in.OriginalRouteSignature, ed25519.SignatureSize, &r.OriginalRouteSignature) ||
		!read(in.OriginalWebhookEvidence, 16384, &r.OriginalWebhookEvidence) ||
		!read(in.OriginalRouteCABundle, 64<<10, &r.OriginalRouteCABundle) ||
		!read(in.OriginalRouteCertificate, 64<<10, &historicalBundle) ||
		!read(cert.Previous, 64<<10, &r.OriginalBundle) || !read(cert.Installed, 64<<10, &installed) ||
		!read(cert.PreviousCA, 64<<10, &r.Root) || !read(cert.InstalledCA, 64<<10, &installedRoot) ||
		!read(a.PreviousConfig, 1<<20, &oldConfig) || !read(a.InstalledConfig, 1<<20, &nextConfig) ||
		!bytes.Equal(r.OriginalBundle, historicalBundle) || !bytes.Equal(r.Root, installedRoot) {
		return RenewalPin{}, nil, ErrRenewal
	}
	oldPath, oldOK := physicalPublicCertificate(oldConfig)
	nextPath, nextOK := physicalPublicCertificate(nextConfig)
	if !oldOK || !nextOK || oldPath != r.SourceCertificatePath || nextPath != r.SourceCertificatePath {
		return RenewalPin{}, nil, ErrRenewal
	}
	r.PreviousConfigSHA256, r.InstalledConfigSHA256 = evidenceDigest(oldConfig), evidenceDigest(nextConfig)
	if !bytes.Equal(r.OriginalBundle, installed) {
		if p.PostTerminalValidThrough == nil {
			return RenewalPin{}, nil, ErrRenewal
		}
		r.Successor = &PublicWebhookSuccessorChain{Bundle: installed, ValidThrough: p.PostTerminalValidThrough.UTC()}
	}
	pin, ok := r.pin(p, now)
	if !ok {
		return RenewalPin{}, nil, ErrRenewal
	}
	return pin, r, nil
}

// Physical ingress configuration itself is held and checked as one exact
// structured old/new transition by the trust-pin validator. Require the
// exact public certificate key; case aliases are not a valid source.
func physicalPublicCertificate(raw []byte) (string, bool) {
	var doc map[string]json.RawMessage
	if !pilotingress.UniqueJSONObject(raw) || json.Unmarshal(raw, &doc) != nil {
		return "", false
	}
	for field := range doc {
		if strings.EqualFold(field, "PublicCertificate") && field != "PublicCertificate" {
			return "", false
		}
	}
	value, exists := doc["PublicCertificate"]
	if !exists {
		return "", true
	}
	var path string
	if json.Unmarshal(value, &path) != nil || !measuredPublicPath(path) {
		return "", false
	}
	return path, true
}

func (p DIRRenewalPlan) validPublicWebhookChain(now time.Time) bool {
	r := p.PostTerminalPublicWebhookChain
	var found *RenewalPin
	for _, pin := range p.Pins {
		if pin.Role == PublicWebhookRenewalRole {
			if found != nil {
				return false
			}
			copy := pin
			found = &copy
		}
	}
	if r == nil {
		return found == nil && (len(p.PostTerminalTrustPins) != 1 || p.PostTerminalTrustPins[0].PublicCertificate == "") &&
			(p.PostTerminalHeldGateway == nil || p.PostTerminalHeldGateway.PublicWebhookSuccessorSHA256 == "")
	}
	if found == nil || len(p.PostTerminalTrustPins) != 1 {
		return false
	}
	physical := p.PostTerminalTrustPins[0]
	if physical.PublicCertificate != r.SourceCertificatePath || physical.PreviousConfigSHA256 != r.PreviousConfigSHA256 || physical.InstalledConfigSHA256 != r.InstalledConfigSHA256 {
		return false
	}
	pin, ok := r.pin(p, now)
	if !ok || *found != pin || !r.successorReviewBound(p) {
		return false
	}
	callback, err := p.MetadataCallbackSuccessor()
	if err != nil {
		return false
	}
	if callback != nil {
		review, valid := r.historicalReview(p, now)
		if !valid || review.RouteLeafSHA256["metadata"] != callback.Pin.Previous ||
			review.RouteLeafSHA256["callback"] != callback.Pin.Previous {
			return false
		}
	}
	// Both historic and current intermediate keys must remain isolated
	// from every private domain (including native owner/reviewer keys).
	for _, raw := range [][]byte{r.OriginalBundle, r.CurrentBundle()} {
		chain, ok := publicCerts(raw, 8)
		if !ok {
			return false
		}
		for _, ca := range chain[1:] {
			key := renewalKeyDigest(ca.PublicKey)
			fence, _ := hex.DecodeString(p.PostTerminalFencePublicKey)
			if key == p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 ||
				key == GatewaySuccessorReviewKeySHA256(ed25519.PublicKey(fence)) || key == physical.KeySHA256 {
				return false
			}
			for _, role := range p.Pins {
				if key == role.LeafKey || key == role.PreviousCAKey || key == role.InstalledCAKey {
					return false
				}
			}
		}
	}
	return true
}

// PublicWebhookSuccessorListenerMatches binds a renewed chain's actual
// listener to the unchanged, reviewer-signed URL authority. DNS names are
// verified by TLS SAN; the independently reviewed physical ingress owns its
// address. The explicit/default public HTTPS port and literal IP (if used)
// must match, rather than validating a different TLS service with the key.
func (p DIRRenewalPlan) PublicWebhookSuccessorListenerMatches(listen string, now time.Time) bool {
	r := p.PostTerminalPublicWebhookChain
	if r == nil || r.Successor == nil {
		return true // retain existing unchanged-chain semantics
	}
	review, ok := r.historicalReview(p, now)
	host, hostOK := publicWebhookHostname(review.WebhookURL)
	u, e := url.Parse(review.WebhookURL)
	endpoint, ep := netip.ParseAddrPort(listen)
	if !ok || !hostOK || e != nil || ep != nil || !endpoint.Addr().Is4() || endpoint.String() != listen {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if strconv.Itoa(int(endpoint.Port())) != port {
		return false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip == endpoint.Addr()
	}
	return true
}

// PublicWebhookTLSMaterial returns the exact validated server name, trust
// anchor and ordered peer chain, only for use in the independent physical
// read-only listener observation. It never grants a route or a TLS client key.
func (p DIRRenewalPlan) PublicWebhookTLSMaterial(now time.Time) (string, []byte, [][]byte, error) {
	r := p.PostTerminalPublicWebhookChain
	if r == nil || !p.validPublicWebhookChain(now) {
		return "", nil, nil, ErrRenewal
	}
	review, _ := r.historicalReview(p, now)
	host, _ := publicWebhookHostname(review.WebhookURL)
	certs, _ := publicCerts(r.CurrentBundle(), 8)
	var peers [][]byte
	for _, cert := range certs {
		peers = append(peers, cert.Raw)
	}
	return host, bytes.Clone(r.Root), peers, nil
}
