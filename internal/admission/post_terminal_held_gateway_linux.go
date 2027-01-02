//go:build linux

package admission

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PostTerminalHeldGatewayReview records a fresh actual-site review. The old
// gateway plan was prospective, never an installed native gateway config.
// This is not a gateway installation authorization. The original route
// reviewer signs this exact evidence before the native plan is constructed;
// the distinct fence authority subsequently signs that complete plan.
type PostTerminalHeldGatewayReview struct {
	Version                  string                `json:"version"`
	PriorWriterProofSHA256   string                `json:"prior_writer_proof_sha256"`
	PriorReviewPacketSHA256  string                `json:"prior_review_packet_sha256"`
	HeldPlanSHA256           string                `json:"held_plan_sha256"`
	SealedStockReceiptSHA256 string                `json:"sealed_stock_receipt_sha256"`
	SealedLeafSource         HeldGatewayPublicFile `json:"sealed_leaf_source"`
	SealedIssuerSource       HeldGatewayPublicFile `json:"sealed_issuer_source"`
	SuccessorConfigSHA256    string                `json:"successor_config_sha256"`
	// Optional only for the existing retained-public-chain path. A renewed
	// public leaf requires a fresh independently reviewed exact chain packet.
	PublicWebhookSuccessorSHA256 string `json:"public_webhook_successor_sha256,omitempty"`
	RoleSourcesSHA256            string `json:"role_sources_sha256"`
	Host                         string `json:"host"`
	BootID                       string `json:"boot_id"`
	ConfigDirectory              string `json:"config_directory"`
	ConfigDirectoryDevice        uint64 `json:"config_directory_device"`
	ConfigDirectoryInode         uint64 `json:"config_directory_inode"`
	ConfigDirectoryUID           uint32 `json:"config_directory_uid"`
	ConfigDirectoryGID           uint32 `json:"config_directory_gid"`
	// Hashes of actual, independently acquired inventories (not caller claims
	// about a prospective packet). The authority must inspect these inventories
	// and classify all entries before signing the empty native-gateway sets.
	UnitInventorySHA256    string   `json:"unit_inventory_sha256"`
	ProcessInventorySHA256 string   `json:"process_inventory_sha256"`
	SocketInventorySHA256  string   `json:"socket_inventory_sha256"`
	NativeGatewayUnits     []string `json:"native_gateway_units"`
	NativeGatewayProcesses []string `json:"native_gateway_processes"`
	NativeGatewaySockets   []string `json:"native_gateway_sockets"`
	// The independently measured held-generation routes which the successor
	// config may reference. Actual commissioning is separate and still held.
	ManagedStockEndpoint     string `json:"managed_stock_endpoint"`
	ManagedStockServerSPKI   string `json:"managed_stock_server_spki_sha256"`
	ManagedStockServerRole   string `json:"managed_stock_server_role"`
	NativeListen             string `json:"native_listen"`
	OriginalWriterEndpoint   string `json:"original_writer_endpoint"`
	WriterRelayEndpoint      string `json:"writer_relay_endpoint"`
	WriterRelayTLSServerName string `json:"writer_relay_tls_server_name"`
	// Reviewed destination path and staged public PEM for each actual native TLS consumer.
	TLSReferences []HeldGatewayTLSReference `json:"tls_references"`
	ObservedUnix  int64                     `json:"observed_unix"`
	Signature     string                    `json:"signature_hex"`
}

type HeldGatewayPublicFile struct {
	Path      string `json:"path"`
	Device    uint64 `json:"device"`
	Inode     uint64 `json:"inode"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	PEMSHA256 string `json:"pem_sha256"`
}

func (r PostTerminalHeldGatewayReview) validSealedGatewayFiles() bool {
	base := strings.TrimSuffix(r.ConfigDirectory, "/controller-config")
	leaf, issuer := r.SealedLeafSource, r.SealedIssuerSource
	if leaf.Path != base+"/supervisor-admin/initial-provider-tls/gateway-server-cert.pem" ||
		!strings.HasPrefix(issuer.Path, base+"/garm-config/") || filepath.Clean(issuer.Path) != issuer.Path ||
		!strings.HasSuffix(issuer.Path, "-ca.pem") || strings.ContainsRune(issuer.Path, 0) {
		return false
	}
	if leaf.Device != r.ConfigDirectoryDevice || issuer.Device != r.ConfigDirectoryDevice || leaf.Inode == 0 || issuer.Inode == 0 || leaf.Inode == issuer.Inode ||
		!nonZeroDigest(leaf.PEMSHA256) || !nonZeroDigest(issuer.PEMSHA256) || leaf.PEMSHA256 == issuer.PEMSHA256 {
		return false
	}
	return true
}

type HeldGatewayTLSReference struct {
	Field           string `json:"field"`
	Role            string `json:"role"`
	Kind            string `json:"kind"`
	ConfigPath      string `json:"config_path"`
	StagedPublicPEM string `json:"staged_public_pem"`
}

func validHeldGatewayTLSRefs(refs []HeldGatewayTLSReference) bool {
	fields := map[string]string{
		"/active_tier1_writer/gateway_tls/certificate": "gateway", "/active_tier1_writer/gateway_tls/ca": "gateway",
		"/active_tier1_writer/allocator_tls/certificate": "allocator", "/active_tier1_writer/allocator_tls/ca": "allocator",
		"/server_tls/certificate": "external-server/managed-gateway-stock", "/server_tls/ca": "external-server/managed-gateway-stock",
		"/garm/tls/certificate": "external-client/", "/garm/tls/ca": "external-client/",
	}
	if len(refs) != len(fields) {
		return false
	}
	reader := ""
	for _, ref := range refs {
		role, ok := fields[ref.Field]
		if !ok || !bindingName(ref.Role) || (role == "external-client/" && !strings.HasPrefix(ref.Role, role) || role != "external-client/" && role != ref.Role) ||
			!strings.HasPrefix(ref.ConfigPath, "/run/controlplane/config/") || filepath.Clean(ref.ConfigPath) != ref.ConfigPath || strings.ContainsRune(ref.ConfigPath, 0) || len(ref.ConfigPath) >= 4096 ||
			!filepath.IsAbs(ref.StagedPublicPEM) || filepath.Clean(ref.StagedPublicPEM) != ref.StagedPublicPEM || strings.ContainsRune(ref.StagedPublicPEM, 0) || len(ref.StagedPublicPEM) >= 4096 ||
			strings.HasSuffix(ref.Field, "/ca") && ref.Kind != "issuer" || strings.HasSuffix(ref.Field, "/certificate") && ref.Kind != "leaf" {
			return false
		}
		if role == "external-client/" {
			if reader != "" && reader != ref.Role {
				return false
			}
			reader = ref.Role
		}
		delete(fields, ref.Field)
	}
	return len(fields) == 0
}

func PostTerminalRoleSourcesDigest(sources []PostTerminalRoleSource) string {
	source := slices.Clone(sources)
	slices.SortFunc(source, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	raw, err := json.Marshal(source)
	if err != nil {
		return ""
	}
	return evidenceDigest(raw)
}

func PostTerminalHeldGatewaySigningBytes(r PostTerminalHeldGatewayReview) []byte {
	r.Signature = ""
	raw, _ := json.Marshal(r)
	return append([]byte("garm-post-terminal-held-gateway-review/v1\x00"), raw...)
}

// The held gateway named the direct private writer address. The managed
// successor must instead use a different private relay at the fixed port, while
// verifying the original direct server address as the TLS identity.
func (r PostTerminalHeldGatewayReview) validWriterRoute() bool {
	direct, de := netip.ParseAddrPort(strings.TrimPrefix(r.OriginalWriterEndpoint, "https://"))
	relay, re := netip.ParseAddrPort(strings.TrimPrefix(r.WriterRelayEndpoint, "https://"))
	return de == nil && re == nil && direct.Addr().Is4() && direct.Addr().IsPrivate() &&
		relay.Addr().Is4() && relay.Addr().IsPrivate() && direct.Addr() != relay.Addr() &&
		direct.Port() == 9440 && relay.Port() == 19440 &&
		r.OriginalWriterEndpoint == "https://"+direct.String() && r.WriterRelayEndpoint == "https://"+relay.String() &&
		r.WriterRelayTLSServerName == direct.Addr().String()
}

// PostTerminalHeldGatewayReviewVersion selects the 60-minute held evidence
// policy for newly measured and independently signed held inventories.
// Historic v1 reviews retain their original 15-minute validity.
const PostTerminalHeldGatewayReviewVersion = "held-gateway-review/v2"

func (r PostTerminalHeldGatewayReview) signingWindow() time.Duration {
	switch r.Version {
	case "held-gateway-review/v1":
		return postTerminalLegacySigningWindow
	case PostTerminalHeldGatewayReviewVersion:
		return postTerminalHeldReviewWindow
	default:
		return 0
	}
}

func (r PostTerminalHeldGatewayReview) validBinding(prior ProspectivePilotProof, now time.Time, priorDigest string) bool {
	if r.signingWindow() == 0 || !prior.completedOriginalRelease() || r.PriorWriterProofSHA256 != priorDigest ||
		!bindingName(r.Host) || !bindingName(r.BootID) || r.ManagedStockEndpoint != "https://127.0.0.1:9445" || r.NativeListen != "127.0.0.1:9443" || !r.validWriterRoute() ||
		!nonZeroDigest(r.ManagedStockServerSPKI) || !strings.HasPrefix(r.ManagedStockServerRole, "external-server/") || !bindingName(r.ManagedStockServerRole) ||
		r.ManagedStockServerRole == "external-server/managed-gateway-stock" || !r.validSealedGatewayFiles() ||
		!filepath.IsAbs(r.ConfigDirectory) || filepath.Clean(r.ConfigDirectory) != r.ConfigDirectory ||
		!strings.HasSuffix(r.ConfigDirectory, "/control/deployment/controller-config") || len(r.ConfigDirectory) >= 4096 || strings.ContainsRune(r.ConfigDirectory, 0) ||
		r.ConfigDirectoryDevice == 0 || r.ConfigDirectoryInode == 0 || !validHeldGatewayTLSRefs(r.TLSReferences) ||
		r.NativeGatewayUnits == nil || len(r.NativeGatewayUnits) != 0 || r.NativeGatewayProcesses == nil || len(r.NativeGatewayProcesses) != 0 || r.NativeGatewaySockets == nil || len(r.NativeGatewaySockets) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, h := range []string{r.PriorWriterProofSHA256, r.PriorReviewPacketSHA256, r.HeldPlanSHA256, r.SealedStockReceiptSHA256, r.SuccessorConfigSHA256, r.RoleSourcesSHA256, r.UnitInventorySHA256, r.ProcessInventorySHA256, r.SocketInventorySHA256} {
		if !nonZeroDigest(h) || seen[h] {
			return false
		}
		seen[h] = true
	}
	if r.PublicWebhookSuccessorSHA256 != "" && (!nonZeroDigest(r.PublicWebhookSuccessorSHA256) || seen[r.PublicWebhookSuccessorSHA256]) {
		return false
	}
	observed := time.Unix(r.ObservedUnix, 0)
	if !observed.After(prior.GatewaySuccessorExclusionRelease.ReleasedAt) || observed.Before(prior.ObservedAt) ||
		observed.After(now) || now.Sub(observed) > r.signingWindow() {
		return false
	}
	return slices.ContainsFunc(prior.BirthScopes, func(s ProspectivePilotScope) bool { return s.Host == r.Host })
}

// VerifyPostTerminalHeldGatewayReview authenticates the actual-site review
// against the original retained, completed reviewer anchor. The signer is
// independent of the operator preparing the new role configuration.
func VerifyPostTerminalHeldGatewayReview(r PostTerminalHeldGatewayReview, prior ProspectivePilotProof, now time.Time) bool {
	raw, err := json.Marshal(prior)
	return err == nil && r.verify(prior, now, evidenceDigest(raw))
}

func (r PostTerminalHeldGatewayReview) verify(prior ProspectivePilotProof, now time.Time, priorDigest string) bool {
	if !r.validBinding(prior, now, priorDigest) {
		return false
	}
	key, err := hex.DecodeString(prior.GatewaySuccessorExclusion.ReviewPublicKey)
	sig, e := hex.DecodeString(r.Signature)
	return err == nil && e == nil && len(key) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		hex.EncodeToString(sig) == r.Signature && ed25519.Verify(ed25519.PublicKey(key), PostTerminalHeldGatewaySigningBytes(r), sig)
}

func (p DIRRenewalPlan) validHeldGateway(now time.Time) bool {
	if p.PostTerminalHeldGateway == nil {
		return true
	}
	r := *p.PostTerminalHeldGateway
	if p.PostTerminal == nil || p.Reboot != nil || !r.verify(*p.PostTerminal, now, p.PostTerminalPriorSHA256) ||
		r.RoleSourcesSHA256 != PostTerminalRoleSourcesDigest(p.PostTerminalRoleSources) {
		return false
	}
	// The held gateway exception does not alter the measured sealed stock
	// stage. All sealed leaf/issuer pins must stay byte-identical.
	required := map[string]bool{"external-server/managed-gateway-stock": true}
	for _, b := range p.Original.Spec.BirthScopes {
		required["provider/"+b.Scope.PoolID] = true
		required["external-client/stock-maintenance-"+b.Authority.ProviderName] = true
	}
	for _, pin := range p.Pins {
		if required[pin.Role] {
			if pin.Previous != pin.Installed || pin.PreviousCA != pin.InstalledCA {
				return false
			}
			delete(required, pin.Role)
		}
	}
	if len(required) != 0 {
		return false
	}
	for _, ref := range r.TLSReferences {
		if !slices.ContainsFunc(p.Pins, func(pin RenewalPin) bool { return pin.Role == ref.Role }) {
			return false
		}
	}
	if !slices.ContainsFunc(p.Pins, func(pin RenewalPin) bool {
		return pin.Role == r.ManagedStockServerRole && pin.LeafKey == r.ManagedStockServerSPKI
	}) {
		return false
	}
	sealed := map[string]bool{}
	for _, ref := range p.PostTerminalRoleSources {
		if ref.Reference != "sealed-gateway-pin" {
			continue
		}
		expected := r.SealedLeafSource.Path
		if ref.Kind == "issuer" {
			expected = r.SealedIssuerSource.Path
		}
		if ref.Role != "external-server/managed-gateway-stock" || ref.CertificatePath != expected || sealed[ref.Kind] {
			return false
		}
		sealed[ref.Kind] = true
	}
	if !sealed["leaf"] || !sealed["issuer"] {
		return false
	}
	return slices.ContainsFunc(p.Original.Spec.BirthScopes, func(b Tier1BirthScope) bool {
		return b.Scope.Host == r.Host && b.BootID == r.BootID
	})
}

// A held plan deliberately has pin references, not path references. Only
// these exact activation/managed stock pins may cite a held pin; the CLI
// independently reads the corresponding retained public leaf and issuer.
func HeldGatewayPinField(role string) string {
	if role == "external-server/managed-gateway-stock" {
		return "/Stage/GatewayServerLeafSHA256"
	}
	return ""
}

// CheckLocalAbsence is only for the native ledger operator on the reviewer-
// bound same-boot host. Offline signers must not pretend to inspect it.
// Independent review also covers all service units, sockets and namespaces,
// including remote custody; this local check is a further, narrower gate.
func (r PostTerminalHeldGatewayReview) CheckLocalAbsence() bool {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != r.BootID {
		return false
	}
	real, e := filepath.EvalSymlinks(r.ConfigDirectory)
	if e != nil || real != r.ConfigDirectory {
		return false
	}
	info, e := os.Lstat(real)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != r.ConfigDirectoryDevice || st.Ino != r.ConfigDirectoryInode || st.Uid != r.ConfigDirectoryUID || st.Gid != r.ConfigDirectoryGID {
		return false
	}
	if _, e = os.Lstat(filepath.Join(real, "gateway.json")); !os.IsNotExist(e) {
		return false
	}
	entries, e := os.ReadDir(real)
	if e != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			return false
		}
	}
	// The native capacity-gateway binary has a truncated Linux comm name.
	// Also check its executable name where accessible; no command lines or
	// environment/credential contents are read.
	procs, e := os.ReadDir("/proc")
	if e != nil || len(procs) > 32768 {
		return false
	}
	for _, entry := range procs {
		if _, e = strconv.Atoi(entry.Name()); e != nil {
			continue
		}
		path := filepath.Join("/proc", entry.Name())
		comm, e := os.ReadFile(filepath.Join(path, "comm"))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return false
		}
		name := strings.TrimSpace(string(comm))
		if name == "capacity-gatewa" || name == "capacity-gateway" {
			return false
		}
		exe, e := os.Readlink(filepath.Join(path, "exe"))
		if e == nil && filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == "capacity-gateway" {
			return false
		}
	}
	return true
}
