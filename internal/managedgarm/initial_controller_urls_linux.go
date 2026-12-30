package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const initialControllerURLReviewVersion = "managed-stock-controller-urls-review/v1"
const initialStockLocalAgentURL = "https://127.0.0.1:9998"

// InitialControllerURLCommissioning is an explicit root-supervisor operation.
// Review and signer pins must be independently reviewed and supplied by the
// operator. The command performs only namespace-loopback stock API requests;
// it never probes an external endpoint or changes an edge/firewall.
type InitialControllerURLCommissioning struct {
	Boundary           Specification
	ReviewSHA256       string `json:"review_sha256"`
	ReviewerSPKISHA256 string `json:"reviewer_spki_sha256"`
}

type initialControllerURLGeneration struct {
	StockID, ControllerUUID, Namespace, NetworkID string
	BootID, PassthroughGeneration                 string
	NamespaceDev, NamespaceInode                  uint64
	PIDs                                          [3]int
	Starts                                        [3]uint64
}
type initialControllerURLRouteEvidence struct {
	Version              string                         `json:"version"`
	Role                 string                         `json:"role"`
	Generation           initialControllerURLGeneration `json:"generation"`
	URL                  string                         `json:"url"`
	LeafSHA256           string                         `json:"leaf_sha256"`
	EndpointReached      bool                           `json:"endpoint_reached"`
	AdminSurfaceExcluded bool                           `json:"admin_surface_excluded"`
	PrivateOnly          bool                           `json:"private_only"`
	HMACOnly             bool                           `json:"hmac_only"`
	ObservedAt           time.Time                      `json:"observed_at"`
}
type initialControllerURLReview struct {
	Version                       string                         `json:"version"`
	Generation                    initialControllerURLGeneration `json:"generation"`
	MetadataURL                   string                         `json:"metadata_url"`
	CallbackURL                   string                         `json:"callback_url"`
	WebhookURL                    string                         `json:"webhook_url"`
	AgentURL                      string                         `json:"agent_url"`
	ProtectedRunnerAgentUnused    bool                           `json:"protected_runner_agent_unused"`
	CABundleSHA256                string                         `json:"ca_bundle_sha256"`
	RouteLeafSHA256               map[string]string              `json:"route_leaf_sha256"`
	ReachabilityEvidenceSHA256    map[string]string              `json:"reachability_evidence_sha256"`
	FreshEmptyStockEvidenceSHA256 string                         `json:"fresh_empty_stock_evidence_sha256"`
	IssuedAt, ExpiresAt           time.Time
}
type initialControllerURLState struct {
	ControllerUUID       string `json:"controller_id"`
	MetadataURL          string `json:"metadata_url"`
	CallbackURL          string `json:"callback_url"`
	WebhookURL           string `json:"webhook_url"`
	ControllerWebhookURL string `json:"controller_webhook_url"`
	AgentURL             string `json:"agent_url"`
	CABundle             []byte `json:"ca_cert_bundle"`
	AllowInsecureAgent   bool   `json:"allow_insecure_garm_agent"`
	SyncAgentTools       bool   `json:"enable_agent_tools_sync"`
}

var initialRouteDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validInitialHTTPSRoute(raw, path string) bool {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00\\%") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Path != path || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != raw {
		return false
	}
	host := u.Hostname()
	if host == "" || host != strings.ToLower(host) || strings.HasSuffix(host, ".") || host == "localhost" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			return false
		}
	} else {
		if !strings.Contains(host, ".") || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
			return false
		}
		for _, part := range strings.Split(host, ".") {
			if !initialRouteDNSLabel.MatchString(part) {
				return false
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 || strconv.Itoa(n) != port || u.Host != net.JoinHostPort(host, port) {
			return false
		}
	} else if u.Host != host {
		return false
	}
	return true
}
func validInitialControllerURLReview(r initialControllerURLReview, now time.Time) bool {
	if r.Version != initialControllerURLReviewVersion || !digest.MatchString(r.Generation.StockID) || !stockUUID(r.Generation.ControllerUUID) || r.Generation.Namespace == "" || !stockUUID(r.Generation.BootID) || !digest.MatchString(r.Generation.PassthroughGeneration) || r.Generation.NamespaceInode == 0 || !digest.MatchString(r.Generation.NetworkID) || !r.ProtectedRunnerAgentUnused || r.AgentURL != initialStockLocalAgentURL || !validInitialHTTPSRoute(r.MetadataURL, "/api/v1/metadata") || !validInitialHTTPSRoute(r.CallbackURL, "/api/v1/callbacks") || !validInitialHTTPSRoute(r.WebhookURL, "/webhooks") || !digest.MatchString(r.CABundleSHA256) || !digest.MatchString(r.FreshEmptyStockEvidenceSHA256) || len(r.RouteLeafSHA256) != 3 || len(r.ReachabilityEvidenceSHA256) != 3 || r.IssuedAt.IsZero() || r.ExpiresAt.IsZero() || r.IssuedAt.After(now) || !now.Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.IssuedAt) > 24*time.Hour {
		return false
	}
	for i := 0; i < 3; i++ {
		if r.Generation.PIDs[i] <= 1 || r.Generation.Starts[i] == 0 {
			return false
		}
	}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		if !digest.MatchString(r.RouteLeafSHA256[role]) || !digest.MatchString(r.ReachabilityEvidenceSHA256[role]) {
			return false
		}
	}
	return true
}
func canonicalInitialPublicCABundle(raw []byte) bool {
	var encoded []byte
	rest := raw
	seen := map[string]bool{}
	for len(rest) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----\n")) {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || seen[hashBytes(block.Bytes)] || !cert.IsCA {
			return false
		}
		seen[hashBytes(block.Bytes)] = true
		encoded = append(encoded, pem.EncodeToMemory(block)...)
		rest = tail
	}
	return len(seen) > 0 && bytes.Equal(encoded, raw)
}
func verifyInitialRouteCertificate(raw, ca []byte, pin, route string) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || hashBytes(block.Bytes) != pin {
		return ErrBoundary
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ErrBoundary
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return ErrBoundary
	}
	intermediates := x509.NewCertPool()
	if len(bytes.TrimSpace(rest)) > 0 && (!initialValidCABundle(rest) || !intermediates.AppendCertsFromPEM(rest)) {
		return ErrBoundary
	}
	u, err := url.Parse(route)
	if err != nil {
		return ErrBoundary
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: u.Hostname(), Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return ErrBoundary
	}
	return nil
}
func validInitialRouteEvidence(raw []byte, role, route string, r initialControllerURLReview) bool {
	if len(raw) == 0 || hashBytes(raw) != r.ReachabilityEvidenceSHA256[role] {
		return false
	}
	var e initialControllerURLRouteEvidence
	if gatewayrpc.Decode(bytes.NewReader(raw), &e) != nil || e.Version != "managed-stock-route-evidence/v1" || e.Role != role || e.Generation != r.Generation || e.URL != route || e.LeafSHA256 != r.RouteLeafSHA256[role] || !e.EndpointReached || !e.AdminSurfaceExcluded || e.ObservedAt.IsZero() || e.ObservedAt.After(r.IssuedAt) || r.IssuedAt.Sub(e.ObservedAt) > time.Hour {
		return false
	}
	if role == "metadata" || role == "callback" {
		return e.PrivateOnly && !e.HMACOnly
	}
	return role == "webhook" && e.HMACOnly
}
func initialURLReviewMaterial(raw, pub, sig, ca []byte, certs, evidence map[string][]byte, p InitialControllerURLCommissioning, now time.Time) (initialControllerURLReview, []byte, error) {
	if !digest.MatchString(p.ReviewSHA256) || !digest.MatchString(p.ReviewerSPKISHA256) || hashBytes(raw) != p.ReviewSHA256 {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	block, rest := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || hashBytes(block.Bytes) != p.ReviewerSPKISHA256 {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, raw, sig) {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	var review initialControllerURLReview
	if gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil || !validInitialControllerURLReview(review, now) {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	if !canonicalInitialPublicCABundle(ca) || hashBytes(ca) != review.CABundleSHA256 || len(certs) != 3 || len(evidence) != 3 {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	for role, route := range map[string]string{"metadata": review.MetadataURL, "callback": review.CallbackURL, "webhook": review.WebhookURL} {
		if verifyInitialRouteCertificate(certs[role], ca, review.RouteLeafSHA256[role], route) != nil || !validInitialRouteEvidence(evidence[role], role, route, review) {
			return initialControllerURLReview{}, nil, ErrBoundary
		}
	}
	return review, ca, nil
}
func initialURLReviewFiles(files *bootstrapFiles, p InitialControllerURLCommissioning, reviewedAt time.Time) (initialControllerURLReview, []byte, error) {
	if files == nil {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	read := func(name string, limit int64) ([]byte, error) {
		raw, _, err := providerFile(files.root, name, limit, 0, false)
		return raw, err
	}
	raw, err := read("controller-url-review.json", 16384)
	if err != nil {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	pub, err := read("controller-url-review-public.pem", 4096)
	if err != nil {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	sig, err := read("controller-url-review.sig", ed25519.SignatureSize)
	if err != nil {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	ca, err := read("controller-url-ca.pem", 64<<10)
	if err != nil {
		return initialControllerURLReview{}, nil, ErrBoundary
	}
	certs := map[string][]byte{}
	evidence := map[string][]byte{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		cert, err := read("controller-url-"+role+"-cert.pem", 64<<10)
		if err != nil {
			return initialControllerURLReview{}, nil, ErrBoundary
		}
		certs[role] = cert
		proof, err := read("controller-url-"+role+"-evidence.json", 16384)
		if err != nil {
			return initialControllerURLReview{}, nil, ErrBoundary
		}
		evidence[role] = proof
	}
	return initialURLReviewMaterial(raw, pub, sig, ca, certs, evidence, p, reviewedAt)
}

func initialControllerURLActualGeneration(ctx context.Context, s *Session, networkID string) (initialControllerURLGeneration, error) {
	if s == nil || initialGatewayAbsent(s.spec) != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	return measuredControllerGeneration(ctx, s, networkID)
}

func measuredControllerGeneration(ctx context.Context, s *Session, networkID string) (initialControllerURLGeneration, error) {
	if s == nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	o, err := Observe(ctx, s.spec)
	if err != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	boot, err := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || !stockUUID(strings.TrimSpace(string(boot))) {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	generation, err := passthroughGeneration(o)
	if err != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", o.garmPID))
	if err != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	defer root.Close()
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", o.garmPID))
	if err != nil || verifyDormantExecutable(root, StockGARM022AMD64SHA256, running) != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	command, err := boundedRead(fmt.Sprintf("/proc/%d/cmdline", o.garmPID), 8192)
	if err != nil || !bytes.Equal(command, []byte("/bin/garm\x00--config\x00/etc/garm/garm.toml\x00")) {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	status, err := boundedRead(fmt.Sprintf("/proc/%d/status", o.garmPID), 64<<10)
	if err != nil || !providerProcessIdentity(status) {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	daemon, err := openRestartDocker(s.spec.DockerSocket)
	if err != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	defer daemon.transport.CloseIdleConnections()
	if initialInternalNetwork(ctx, daemon, InitialProviderTransitionConfig{Boundary: s.spec, InternalNetworkID: networkID}, true) != nil {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	after, err := Observe(ctx, s.spec)
	if err != nil || after.containerPIDs != o.containerPIDs || after.containerStarts != o.containerStarts || after.namespace != o.namespace || after.namespaceDev != o.namespaceDev || after.namespaceIno != o.namespaceIno {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	afterBoot, err := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	afterGeneration, gerr := passthroughGeneration(after)
	if err != nil || gerr != nil || !bytes.Equal(boot, afterBoot) || afterGeneration != generation {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	return initialControllerURLGeneration{StockID: s.spec.GarmID, ControllerUUID: s.ControllerID(), Namespace: o.namespace, NetworkID: networkID, BootID: strings.TrimSpace(string(boot)), PassthroughGeneration: generation, NamespaceDev: o.namespaceDev, NamespaceInode: o.namespaceIno, PIDs: o.containerPIDs, Starts: o.containerStarts}, nil
}
func initialControllerURLRead(ctx context.Context, s *Session) (initialControllerURLState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" {
		return initialControllerURLState{}, ErrBoundary
	}
	raw, err := s.exchange(ctx, http.MethodGet, "/api/v1/controller", s.token, nil)
	var state initialControllerURLState
	if err != nil || json.Unmarshal(raw, &state) != nil || state.ControllerUUID != s.record.ControllerID {
		return initialControllerURLState{}, ErrBoundary
	}
	return state, nil
}
func initialControllerURLBlank(s initialControllerURLState) bool {
	return stockUUID(s.ControllerUUID) && s.MetadataURL == "" && s.CallbackURL == "" && s.WebhookURL == "" && (s.ControllerWebhookURL == "" || s.ControllerWebhookURL == s.ControllerUUID) && s.AgentURL == "" && len(s.CABundle) == 0 && !s.AllowInsecureAgent && !s.SyncAgentTools
}
func initialControllerURLMatches(s initialControllerURLState, r initialControllerURLReview, ca []byte) bool {
	return s.ControllerUUID == r.Generation.ControllerUUID && s.MetadataURL == r.MetadataURL && s.CallbackURL == r.CallbackURL && s.WebhookURL == r.WebhookURL && s.ControllerWebhookURL == r.WebhookURL+"/"+r.Generation.ControllerUUID && s.AgentURL == r.AgentURL && bytes.Equal(s.CABundle, ca) && !s.AllowInsecureAgent && !s.SyncAgentTools
}

// The protected Runner.Listener does not use upstream GARM agent. Its real
// stock-local authenticated endpoint is held loopback-only, never a fake URL
// or an externally reachable route. Probe no credentials and require denial.
func initialStockLocalAgentEndpoint(ctx context.Context, s *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.check(ctx)
	if err != nil {
		return ErrBoundary
	}
	ns, err := o.OpenNetworkNamespace()
	if err != nil {
		return ErrBoundary
	}
	defer ns.Close()
	transport := &http.Transport{Proxy: nil, TLSClientConfig: s.trust, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialNamespace(ctx, ns) }}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrBoundary }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, initialStockLocalAgentURL+"/agent", nil)
	if err != nil {
		return ErrBoundary
	}
	response, err := client.Do(req)
	if err != nil {
		return ErrBoundary
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized && response.StatusCode != http.StatusForbidden {
		return ErrBoundary
	}
	_, err = s.check(ctx)
	return err
}

type initialControllerURLIntent struct {
	Version, ReviewSHA256, ReviewerSPKISHA256 string
	Review                                    initialControllerURLReview
}
type initialControllerURLCompletion struct {
	IntentSHA256 string
	Generation   initialControllerURLGeneration
	CompletedAt  time.Time
}

// CommissionInitialControllerURLs records only the four reviewed stock URLs and
// approved CA bundle. It is one-shot, rejects any preexisting URL/CA, and does
// not dispatch, create a credential/repository/pool or authorize direct egress.
// It verifies independent signed review and certificates offline. Route
// reachability is external independent evidence, not a claim made by this CLI.
func CommissionInitialControllerURLs(ctx context.Context, p InitialControllerURLCommissioning) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validSpec(p.Boundary) || !p.Boundary.GuardedDirStagedGateway || !p.Boundary.RequireUnpublishedIngress {
		return ErrBoundary
	}
	files, err := openBootstrapFiles(p.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	_, _, err = initialReadBase(filepath.Join(filepath.Dir(p.Boundary.AdminSecretDirectory), "garm-config"))
	if err != nil {
		return ErrBoundary
	}
	review, ca, err := initialURLReviewFiles(files, p, time.Now().UTC())
	if err != nil {
		return ErrBoundary
	}
	ctx, cancel := context.WithDeadline(ctx, review.ExpiresAt)
	defer cancel()
	for _, name := range []string{"initial-controller-urls-intent.json", "initial-controller-urls-complete.json", "initial-provider-transition-intent.json"} {
		if _, err := files.root.Lstat(name); !os.IsNotExist(err) {
			return ErrBoundary
		}
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return ErrBoundary
	}
	defer s.Close()
	before, err := initialControllerURLActualGeneration(ctx, s, review.Generation.NetworkID)
	if err != nil || before != review.Generation || initialStockLocalAgentEndpoint(ctx, s) != nil {
		return ErrBoundary
	}
	intent := initialControllerURLIntent{Version: "managed-initial-stock-controller-urls/v1", ReviewSHA256: p.ReviewSHA256, ReviewerSPKISHA256: p.ReviewerSPKISHA256, Review: review}
	read := func() (initialControllerURLState, error) { return initialControllerURLRead(ctx, s) }
	observe := func() (initialControllerURLGeneration, error) {
		return initialControllerURLActualGeneration(ctx, s, review.Generation.NetworkID)
	}
	write := func() (initialControllerURLState, error) {
		payload := struct {
			MetadataURL string `json:"metadata_url"`
			CallbackURL string `json:"callback_url"`
			WebhookURL  string `json:"webhook_url"`
			AgentURL    string `json:"agent_url"`
			CABundle    []byte `json:"ca_cert_bundle"`
		}{review.MetadataURL, review.CallbackURL, review.WebhookURL, review.AgentURL, ca}
		s.mu.Lock()
		defer s.mu.Unlock()
		raw, err := s.exchange(ctx, http.MethodPut, "/api/v1/controller", s.token, payload)
		var state initialControllerURLState
		if err != nil || json.Unmarshal(raw, &state) != nil {
			return initialControllerURLState{}, ErrBoundary
		}
		return state, nil
	}
	postflight := func() error {
		zero, err := s.observeInitialStockResources(ctx)
		if err != nil || zero.StockID != before.StockID || zero.ControllerUUID != before.ControllerUUID || zero.Namespace != before.Namespace || zero.ContainerPIDs != before.PIDs || zero.ContainerStarts != before.Starts || initialLoadedProviders(ctx, s, nil) != nil {
			return ErrBoundary
		}
		return nil
	}
	prove := func() (initialFreshStockProof, error) {
		return observeInitialFreshStockProof(ctx, s, review.Generation.NetworkID)
	}
	return runInitialControllerURLFileProtocol(ctx, files, intent, ca, read, write, observe, prove, postflight)

}

// Private fixtureable journal/transport protocol. Production supplies only the
// namespace-bound typed exchange above; tests never perform a stock write.
func runInitialControllerURLFileProtocol(ctx context.Context, files *bootstrapFiles, intent initialControllerURLIntent, ca []byte, read, write func() (initialControllerURLState, error), observe func() (initialControllerURLGeneration, error), prove func() (initialFreshStockProof, error), postflight func() error) error {
	if ctx == nil || ctx.Err() != nil || files == nil || read == nil || write == nil || observe == nil || prove == nil || postflight == nil || intent.Version != "managed-initial-stock-controller-urls/v1" || !digest.MatchString(intent.ReviewSHA256) || !digest.MatchString(intent.ReviewerSPKISHA256) || !validInitialControllerURLReview(intent.Review, time.Now().UTC()) || hashBytes(ca) != intent.Review.CABundleSHA256 {
		return ErrBoundary
	}
	before, err := observe()
	if err != nil || before != intent.Review.Generation {
		return ErrBoundary
	}
	prior, err := read()
	if err != nil || !initialControllerURLBlank(prior) || prior.ControllerUUID != before.ControllerUUID {
		return ErrBoundary
	}
	reviewedInvariant := ""
	checkProof := func() error {
		proof, err := prove()
		if err != nil || proof.Generation != intent.Review.Generation || !proof.ControllerURLState.blank() {
			return ErrBoundary
		}
		digest, err := initialFreshProofDigest(proof)
		if err != nil || digest != intent.Review.FreshEmptyStockEvidenceSHA256 {
			return ErrBoundary
		}
		invariant, err := initialFreshInvariantDigest(proof)
		if err != nil || (reviewedInvariant != "" && reviewedInvariant != invariant) {
			return ErrBoundary
		}
		reviewedInvariant = invariant
		return nil
	}
	if checkProof() != nil {
		return ErrBoundary
	}
	encoded, err := json.Marshal(intent)
	if err != nil || files.create("initial-controller-urls-intent.json", intent) != nil {
		return ErrBoundary
	}
	actual, err := observe()
	if err != nil || actual != before || ctx.Err() != nil {
		return ErrBoundary
	}
	again, err := read()
	if err != nil || !initialControllerURLBlank(again) || again.ControllerUUID != before.ControllerUUID {
		return ErrBoundary
	}
	if checkProof() != nil || ctx.Err() != nil || !validInitialControllerURLReview(intent.Review, time.Now().UTC()) {
		return ErrBoundary
	}
	writeState, err := write()
	if err != nil || !initialControllerURLMatches(writeState, intent.Review, ca) {
		return ErrBoundary
	}
	after, err := read()
	if err != nil || !initialControllerURLMatches(after, intent.Review, ca) || postflight() != nil {
		return ErrBoundary
	}
	postProof, err := prove()
	if err != nil || postProof.Generation != before || !postProof.ControllerURLState.matches(intent.Review, ca) {
		return ErrBoundary
	}
	invariant, err := initialFreshInvariantDigest(postProof)
	if err != nil || invariant != reviewedInvariant {
		return ErrBoundary
	}
	final, err := observe()
	if err != nil || final != before {
		return ErrBoundary
	}
	reread, err := read()
	if err != nil || !initialControllerURLMatches(reread, intent.Review, ca) {
		return ErrBoundary
	}
	completedAt := time.Now().UTC()
	if !validInitialControllerURLReview(intent.Review, completedAt) {
		return ErrBoundary
	}
	return files.create("initial-controller-urls-complete.json", initialControllerURLCompletion{IntentSHA256: hashBytes(encoded), Generation: final, CompletedAt: completedAt})
}

// Re-read the durable one-shot commissioning evidence and exact current stock
// settings. Original generation is required before the initial provider
// transition. After that transition the separate verified fresh-stock receipt
// authorizes the changed generation; the same controller and reviewed URLs do
// not acquire a new route grant from this function.
func verifyInitialControllerURLReceipt(ctx context.Context, s *Session, sameGeneration bool) error {
	_, err := initialControllerURLReceiptDeadline(ctx, s, sameGeneration)
	return err
}

func initialControllerURLReceiptDeadline(ctx context.Context, s *Session, sameGeneration bool) (time.Time, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || os.Geteuid() != 0 {
		return time.Time{}, ErrBoundary
	}
	files, err := openBootstrapFiles(s.spec.AdminSecretDirectory, 0)
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	defer files.root.Close()
	intent, after, err := commissionedControllerGeneration(files, s.spec, sameGeneration, func(network string) (initialControllerURLGeneration, error) {
		return initialControllerURLActualGeneration(ctx, s, network)
	}, func() (initialControllerURLState, error) { return initialControllerURLRead(ctx, s) })
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	if !sameGeneration {
		return verifyCurrentInitialControllerRouteReviewDeadline(files, intent, intent.Review, after)
	}
	return time.Time{}, nil
}

func commissionedControllerGeneration(files *bootstrapFiles, spec Specification, sameGeneration bool, observe func(string) (initialControllerURLGeneration, error), read func() (initialControllerURLState, error)) (initialControllerURLIntent, initialControllerURLGeneration, error) {
	intent, ca, err := commissionedControllerEvidence(files, spec)
	if err != nil {
		return initialControllerURLIntent{}, initialControllerURLGeneration{}, ErrBoundary
	}
	after, err := checkCommissionedController(intent.Review, ca, sameGeneration, observe, read)
	return intent, after, err
}

func commissionedControllerEvidence(files *bootstrapFiles, spec Specification) (initialControllerURLIntent, []byte, error) {
	var intent initialControllerURLIntent
	var completion initialControllerURLCompletion
	if files.read("initial-controller-urls-intent.json", &intent) != nil || files.read("initial-controller-urls-complete.json", &completion) != nil || intent.Version != "managed-initial-stock-controller-urls/v1" || completion.Generation != intent.Review.Generation || completion.CompletedAt.IsZero() || completion.CompletedAt.After(time.Now().UTC()) || !validInitialControllerURLReview(intent.Review, completion.CompletedAt) {
		return initialControllerURLIntent{}, nil, ErrBoundary
	}
	raw, err := json.Marshal(intent)
	if err != nil || completion.IntentSHA256 != hashBytes(raw) {
		return initialControllerURLIntent{}, nil, ErrBoundary
	}
	review, ca, err := initialURLReviewFiles(files, InitialControllerURLCommissioning{Boundary: spec, ReviewSHA256: intent.ReviewSHA256, ReviewerSPKISHA256: intent.ReviewerSPKISHA256}, completion.CompletedAt)
	if err != nil || !reflect.DeepEqual(review, intent.Review) {
		return initialControllerURLIntent{}, nil, ErrBoundary
	}
	return intent, ca, nil
}

func checkCommissionedController(review initialControllerURLReview, ca []byte, sameGeneration bool, observe func(string) (initialControllerURLGeneration, error), read func() (initialControllerURLState, error)) (initialControllerURLGeneration, error) {
	before, err := observe(review.Generation.NetworkID)
	if err != nil || before.StockID != review.Generation.StockID || before.ControllerUUID != review.Generation.ControllerUUID || (sameGeneration && before != review.Generation) {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	state, err := read()
	if err != nil || !initialControllerURLMatches(state, review, ca) {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	after, err := observe(review.Generation.NetworkID)
	if err != nil || after != before {
		return initialControllerURLGeneration{}, ErrBoundary
	}
	return after, nil
}

// InspectCurrentControllerURLGeneration supplies observation inputs only.
// The fresh signed review remains mandatory at credential dispatch.
func InspectCurrentControllerURLGeneration(ctx context.Context, p InitialControllerURLObservationConfig) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validSpec(p.Boundary) || !p.Boundary.RequireUnpublishedIngress || !p.Boundary.GuardedDirStagedGateway || !digest.MatchString(p.NetworkID) {
		return nil, ErrBoundary
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return nil, ErrBoundary
	}
	defer s.Close()
	files, err := openBootstrapFiles(s.spec.AdminSecretDirectory, 0)
	if err != nil {
		return nil, ErrBoundary
	}
	defer files.root.Close()
	receipt, err := readInitialProviderTransitionEvidence(files, s.spec)
	if err != nil || receipt.Stage.InternalNetworkID != p.NetworkID {
		return nil, ErrBoundary
	}
	intent, after, err := commissionedControllerGeneration(files, s.spec, false, func(network string) (initialControllerURLGeneration, error) {
		if network != p.NetworkID {
			return initialControllerURLGeneration{}, ErrBoundary
		}
		return initialControllerURLActualGeneration(ctx, s, network)
	}, func() (initialControllerURLState, error) { return initialControllerURLRead(ctx, s) })
	if err != nil || ctx.Err() != nil {
		return nil, ErrBoundary
	}
	return currentControllerReport(intent, after, receipt.Stock)
}

func currentControllerReport(intent initialControllerURLIntent, after initialControllerURLGeneration, stock initialStockZeroObservation) ([]byte, error) {
	if after == intent.Review.Generation || after.PIDs != stock.ContainerPIDs || after.Starts != stock.ContainerStarts || after.ControllerUUID != stock.ControllerUUID || after.StockID != stock.StockID || after.Namespace != stock.Namespace || after.BootID != stock.BootID || after.PassthroughGeneration != stock.PassthroughGeneration || after.NamespaceDev != stock.NamespaceDev || after.NamespaceInode != stock.NamespaceInode {
		return nil, ErrBoundary
	}
	return json.Marshal(struct {
		Generation          initialControllerURLGeneration `json:"generation"`
		InitialReviewSHA256 string                         `json:"initial_review_sha256"`
	}{after, intent.ReviewSHA256})
}

// InitialControllerURLObservationConfig pin-selects the actual disposable
// network for a root-only, read-only review generation report.
type InitialControllerURLObservationConfig struct {
	Boundary  Specification
	NetworkID string `json:"network_id"`
}

func InspectInitialControllerURLGeneration(ctx context.Context, p InitialControllerURLObservationConfig) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validSpec(p.Boundary) || !p.Boundary.RequireUnpublishedIngress || !p.Boundary.GuardedDirStagedGateway || !digest.MatchString(p.NetworkID) {
		return nil, ErrBoundary
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return nil, ErrBoundary
	}
	defer s.Close()
	before, err := initialControllerURLActualGeneration(ctx, s, p.NetworkID)
	if err != nil || initialStockLocalAgentEndpoint(ctx, s) != nil {
		return nil, ErrBoundary
	}
	state, err := initialControllerURLRead(ctx, s)
	if err != nil || !initialControllerURLBlank(state) {
		return nil, ErrBoundary
	}
	after, err := initialControllerURLActualGeneration(ctx, s, p.NetworkID)
	if err != nil || after != before {
		return nil, ErrBoundary
	}
	proof, err := observeInitialFreshStockProof(ctx, s, p.NetworkID)
	if err != nil || proof.Generation != after || !proof.ControllerURLState.blank() {
		return nil, ErrBoundary
	}
	digest, err := initialFreshProofDigest(proof)
	if err != nil {
		return nil, ErrBoundary
	}
	return json.Marshal(struct {
		Generation                    initialControllerURLGeneration `json:"generation"`
		FreshEmptyStockEvidenceSHA256 string                         `json:"fresh_empty_stock_evidence_sha256"`
		Proof                         initialFreshStockProof         `json:"fresh_stock_proof"`
	}{after, digest, proof})
}

// The original route authorization describes the old stock generation. Before
// any external credential operation on the successor, require a separately
// observed, freshly signed route/TLS review for this exact generation. The
// supervisor still never makes direct external route probes itself.
type initialCurrentControllerRouteReview struct {
	Pilot               *pilotApproval                 `json:"pilot,omitempty"`
	Version             string                         `json:"version"`
	Generation          initialControllerURLGeneration `json:"generation"`
	InitialReviewSHA256 string                         `json:"initial_review_sha256"`
	RouteEvidenceSHA256 map[string]string              `json:"route_evidence_sha256"`
	IssuedAt, ExpiresAt time.Time
}

func verifyCurrentInitialRouteMaterial(raw, pub, sig []byte, evidence map[string][]byte, intent initialControllerURLIntent, original initialControllerURLReview, generation initialControllerURLGeneration, now time.Time) error {
	block, rest := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || hashBytes(block.Bytes) != intent.ReviewerSPKISHA256 {
		return ErrBoundary
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, raw, sig) {
		return ErrBoundary
	}
	var current initialCurrentControllerRouteReview
	if gatewayrpc.Decode(bytes.NewReader(raw), &current) != nil || current.Version != "managed-stock-current-route-review/v1" || current.Generation != generation || current.InitialReviewSHA256 != intent.ReviewSHA256 || len(current.RouteEvidenceSHA256) != 3 || len(evidence) != 3 || current.IssuedAt.IsZero() || current.ExpiresAt.IsZero() || current.IssuedAt.After(now) || !now.Before(current.ExpiresAt) || current.ExpiresAt.Sub(current.IssuedAt) > 15*time.Minute {
		return ErrBoundary
	}
	// Re-observation binds the original immutable route/leaf pins to fresh
	// witnessed TLS and scope facts on the actual successor generation.
	recheck := original
	recheck.Generation = generation
	recheck.IssuedAt = current.IssuedAt
	recheck.ReachabilityEvidenceSHA256 = current.RouteEvidenceSHA256
	for role, route := range map[string]string{"metadata": original.MetadataURL, "callback": original.CallbackURL, "webhook": original.WebhookURL} {
		raw := evidence[role]
		if !validInitialRouteEvidence(raw, role, route, recheck) {
			return ErrBoundary
		}
		var e initialControllerURLRouteEvidence
		if gatewayrpc.Decode(bytes.NewReader(raw), &e) != nil || now.Sub(e.ObservedAt) > 15*time.Minute {
			return ErrBoundary
		}
	}
	return nil
}
func verifyCurrentInitialControllerRouteReviewDeadline(files *bootstrapFiles, intent initialControllerURLIntent, review initialControllerURLReview, generation initialControllerURLGeneration) (time.Time, error) {
	raw, _, err := providerFile(files.root, "controller-url-current-review.json", 16384, 0, false)
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	return currentReviewDeadline(files, intent, review, generation, raw, nil)
}

func currentReviewDeadline(files *bootstrapFiles, intent initialControllerURLIntent, review initialControllerURLReview, generation initialControllerURLGeneration, raw []byte, o *enrolledObservation) (time.Time, error) {
	read := func(name string, limit int64) ([]byte, error) {
		raw, _, err := providerFile(files.root, name, limit, files.uid, false)
		return raw, err
	}
	pub, err := read("controller-url-review-public.pem", 4096)
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	prefix := "controller-url-current-"
	if o != nil {
		prefix = o.reviewPrefix()
	}
	sig, err := read(prefix+"review.sig", ed25519.SignatureSize)
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	evidence := map[string][]byte{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		value, err := read(prefix+role+"-evidence.json", 16384)
		if err != nil {
			return time.Time{}, ErrBoundary
		}
		evidence[role] = value
	}
	if verifyCurrentInitialRouteMaterial(raw, pub, sig, evidence, intent, review, generation, time.Now().UTC()) != nil {
		return time.Time{}, ErrBoundary
	}
	var current initialCurrentControllerRouteReview
	if gatewayrpc.Decode(bytes.NewReader(raw), &current) != nil || !time.Now().UTC().Before(current.ExpiresAt) {
		return time.Time{}, ErrBoundary
	}
	if o == nil {
		if current.Pilot != nil {
			return time.Time{}, ErrBoundary
		}
	} else {
		writer, err := read(prefix+"writer.json", postTerminalWriterLimit(*o))
		if err != nil {
			return time.Time{}, ErrBoundary
		}
		approval, err := checkPilotWriter(writer, *o, current.IssuedAt)
		if err != nil {
			return time.Time{}, ErrBoundary
		}
		var trust, signature []byte
		if postTerminalObservationPinned(*o) {
			receipt, e := postTerminalReceipt(files, o.PostTerminalRenewalSHA256)
			if e != nil || receipt.Plan.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 != intent.ReviewerSPKISHA256 {
				return time.Time{}, ErrBoundary
			}
			trust, err = read(prefix+postTerminalUpstreamEvidenceFile, postTerminalUpstreamEvidenceLimit)
			if err != nil {
				return time.Time{}, ErrBoundary
			}
			signature, err = read(prefix+postTerminalUpstreamSignatureFile, ed25519.SignatureSize)
			if err != nil {
				return time.Time{}, ErrBoundary
			}
		}
		deadline, e := applyPostTerminalUpstreamApproval(&approval, trust, signature, writer, current.IssuedAt)
		if e != nil || current.ExpiresAt.After(deadline) {
			return time.Time{}, ErrBoundary
		}

		if err != nil || !enrolledWriterExclusionAllowed(writer, *o) || !restartRouteEvidenceAfterStart(*o, evidence, current.IssuedAt) || current.Pilot == nil || *current.Pilot != approval || current.ExpiresAt.After(approval.WriterObservedAt.Add(15*time.Minute)) {
			return time.Time{}, ErrBoundary
		}
	}
	return current.ExpiresAt, nil
}
