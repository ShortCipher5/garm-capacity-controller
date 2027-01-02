//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pilotingress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const postTerminalUpstreamEvidenceFile = "upstream-stock-ingress-evidence.json"
const postTerminalUpstreamSignatureFile = "upstream-stock-ingress-evidence.sig"
const postTerminalUpstreamEvidenceLimit = 128 << 10
const postTerminalUpstreamDomain = "managed-post-terminal-physical-ingress/v1\x00"

// This command runs on the physical ingress parent, NOT the B guest. It
// receives the independently measured B report and portable native receipt,
// and reads only actual physical ingress configuration/cert/socket state.
type PostTerminalUpstreamInspection struct {
	NativeReceipt, Observation                     json.RawMessage
	PreviousConfig, InitialConfig, InstalledConfig string
	IngressPID                                     int
}
type postTerminalUpstreamEvidence struct {
	Version, NativeRenewalSHA256, GatewaySuccessorSHA256, EnrolledObservationSHA256, Endpoint     string
	Generation                                                                                    initialControllerURLGeneration
	PreviousConfigSHA256, InstalledConfigSHA256, PreviousLeafSHA256, CurrentLeafSHA256, KeySHA256 string
	PreviousConfigPath, InitialConfigPath, InstalledConfigPath                                    string
	InitialConfig, ActiveConfig                                                                   []byte
	LeaseExpiresAt                                                                                time.Time
	LeafDER                                                                                       []byte
	IngressPID                                                                                    int
	IngressStart                                                                                  uint64
	IngressExecutableSHA256, PublicListenerIdentity, PrivateListenerIdentity                      string
	ObservedAt                                                                                    time.Time
	PublicWebhook                                                                                 *publicWebhookObservation    `json:",omitempty"`
	MetadataCallback                                                                              *metadataCallbackObservation `json:",omitempty"`
}
type postTerminalIngressConfig struct {
	Controller, PublicListen, PublicCertificate, PublicKey, PrivateListen, PrivateCertificate, PrivateKey, PrivateCA, PrivateCAFingerprint, Upstream, StockCertificate, StockFingerprint string
	PrivatePeers                                                                                                                                                                         []string
	Scopes                                                                                                                                                                               []struct {
		ID                      int64
		Owner, Name, SecretFile string
	}
	Pending   bool
	ExpiresAt string
}

// Exact signed current configuration may renew only its execution expiry.
// The immutable originally installed config is always carried for independent
// off-host review; no other field, cert, key path, scope or peer can move.
func postTerminalIngressLease(initial, active []byte, pin admission.PostTerminalTrustPin, now time.Time) (postTerminalIngressConfig, time.Time, bool) {
	var old, next postTerminalIngressConfig
	if len(initial) == 0 || len(initial) > 32<<10 || len(active) == 0 || len(active) > 32<<10 || hashBytes(initial) != pin.InstalledConfigSHA256 || !pilotingress.UniqueJSONObject(initial) || !pilotingress.UniqueJSONObject(active) || gatewayrpc.Decode(bytes.NewReader(initial), &old) != nil || gatewayrpc.Decode(bytes.NewReader(active), &next) != nil {
		return next, time.Time{}, false
	}
	oldExp, e := time.Parse(time.RFC3339Nano, old.ExpiresAt)
	newExp, ne := time.Parse(time.RFC3339Nano, next.ExpiresAt)
	if e != nil || ne != nil || !oldExp.Equal(pin.IngressExpiresAt) || newExp.UTC().Format(time.RFC3339Nano) != next.ExpiresAt || !pilotingress.ValidExpiry(now, newExp) || newExp.After(pin.ValidUntil) || next.Upstream != pin.Endpoint || next.StockCertificate != pin.InstalledConfigCertificatePath || next.StockFingerprint != pin.Installed {
		return next, time.Time{}, false
	}
	want := old
	want.ExpiresAt = next.ExpiresAt
	if !reflect.DeepEqual(want, next) || newExp.Before(oldExp) || newExp.Equal(oldExp) && !bytes.Equal(active, initial) {
		return next, time.Time{}, false
	}
	return next, newExp, true
}

func postTerminalPublicRead(path string, limit int64) ([]byte, error) {
	if ValidateSupervisorFilePath(path) != nil {
		return nil, ErrBoundary
	}
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, ErrBoundary
	}
	raw, e := securefiles.Read(path, limit)
	if e != nil {
		return nil, ErrBoundary
	}
	again, e := os.Lstat(path)
	if e != nil || !os.SameFile(info, again) {
		return nil, ErrBoundary
	}
	return raw, nil
}
func postTerminalPinnedLeaf(path, pin, key string) (*x509.Certificate, error) {
	b, e := postTerminalPublicRead(path, 64<<10)
	block, rest := pem.Decode(b)
	if e != nil || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrBoundary
	}
	c, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !c.IsCA || !bytes.Equal(c.RawSubject, c.RawIssuer) || c.CheckSignatureFrom(c) != nil || c.VerifyHostname("127.0.0.1") != nil || hashBytes(c.Raw) != pin || hashBytes(c.RawSubjectPublicKeyInfo) != key {
		return nil, ErrBoundary
	}
	return c, nil
}

// Inspect only an actual root-operated pilot ingress invocation. No arbitrary
// endpoint, credential or config writes, HTTP methods or job dispatch.
func inspectPilotIngressProcess(pid int, config string) (uint64, string, error) {
	if pid <= 1 || ValidateSupervisorFilePath(config) != nil {
		return 0, "", ErrBoundary
	}
	root := filepath.Join("/proc", strconv.Itoa(pid))
	start, e := processStartTime(pid)
	if e != nil || start == 0 {
		return 0, "", ErrBoundary
	}
	info, e := os.Stat(root)
	if e != nil || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return 0, "", ErrBoundary
	}
	cmd, e := os.ReadFile(filepath.Join(root, "cmdline"))
	if e != nil || len(cmd) > 8192 {
		return 0, "", ErrBoundary
	}
	args := bytes.Split(bytes.TrimSuffix(cmd, []byte{0}), []byte{0})
	if len(args) != 3 || filepath.Base(string(args[0])) != "capacity-pilot-ingress" || string(args[1]) != "--allow-disposable-pilot-ingress" || string(args[2]) != config {
		return 0, "", ErrBoundary
	}
	f, e := os.Open(filepath.Join(root, "exe"))
	if e != nil {
		return 0, "", ErrBoundary
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > 128<<20 || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm()&0022 != 0 {
		return 0, "", ErrBoundary
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 128<<20+1))
	if e != nil || n != fi.Size() {
		return 0, "", ErrBoundary
	}
	again, e := processStartTime(pid)
	if e != nil || again != start {
		return 0, "", ErrBoundary
	}
	return start, hex.EncodeToString(h.Sum(nil)), nil
}

func InspectPostTerminalUpstreamTrust(ctx context.Context, in PostTerminalUpstreamInspection) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || in.IngressPID <= 1 || in.PreviousConfig == in.InstalledConfig || in.PreviousConfig == in.InitialConfig {
		return nil, ErrBoundary
	}
	var o enrolledObservation
	if gatewayrpc.Decode(bytes.NewReader(in.Observation), &o) != nil {
		return nil, ErrBoundary
	}
	r, e := decodePostTerminalReceipt(in.NativeReceipt, o.PostTerminalRenewalSHA256)
	if e != nil || len(r.Plan.PostTerminalTrustPins) != 1 || r.Plan.PostTerminal.GatewaySuccessorExclusionRelease.ReceiptSHA256 != o.GatewaySuccessorSHA256 {
		return nil, ErrBoundary
	}
	pin := r.Plan.PostTerminalTrustPins[0]
	now := time.Now().UTC()
	_, last, ok := restartReviewTimes(o, now)
	if !ok || !now.After(last) {
		return nil, ErrBoundary
	}
	readConfigs := func() ([]byte, []byte, postTerminalIngressConfig, time.Time, error) {
		a, e := postTerminalPublicRead(in.PreviousConfig, 32<<10)
		b, be := postTerminalPublicRead(in.InitialConfig, 32<<10)
		c, ce := postTerminalPublicRead(in.InstalledConfig, 32<<10)
		if e != nil || be != nil || ce != nil || hashBytes(a) != pin.PreviousConfigSHA256 {
			return nil, nil, postTerminalIngressConfig{}, time.Time{}, ErrBoundary
		}
		parsed, expiry, ok := postTerminalIngressLease(b, c, pin, time.Now().UTC())
		if !ok {
			return nil, nil, parsed, expiry, ErrBoundary
		}
		return b, c, parsed, expiry, nil
	}
	initial, active, cfg, expiry, e := readConfigs()
	if e != nil {
		return nil, ErrBoundary
	}
	old, e := postTerminalPinnedLeaf(pin.PreviousConfigCertificatePath, pin.Previous, pin.KeySHA256)
	current, ce := postTerminalPinnedLeaf(pin.InstalledConfigCertificatePath, pin.Installed, pin.KeySHA256)
	if e != nil || ce != nil || !old.NotAfter.Equal(pin.PreviousValidUntil) || !current.NotAfter.Equal(pin.ValidUntil) || now.Before(old.NotAfter) || now.Before(current.NotBefore) || !now.Before(current.NotAfter) {
		return nil, ErrBoundary
	}
	process := func() (uint64, string, string, error) {
		start, exe, e := inspectPilotIngressProcess(in.IngressPID, in.InstalledConfig)
		if e != nil || exe != pin.IngressExecutableSHA256 {
			return 0, "", "", ErrBoundary
		}
		a, e := writerListenerIdentity(PrivatePassthroughConfig{Writer: cfg.PublicListen, WriterPID: in.IngressPID, WriterExecutableSHA256: exe})
		b, be := writerListenerIdentity(PrivatePassthroughConfig{Writer: cfg.PrivateListen, WriterPID: in.IngressPID, WriterExecutableSHA256: exe})
		if e != nil || be != nil || a == b || !validIngressListenerIdentity(a, in.IngressPID, start, exe) || !validIngressListenerIdentity(b, in.IngressPID, start, exe) {
			return 0, "", "", ErrBoundary
		}
		return start, a, b, nil
	}
	start, pub, priv, e := process()
	if e != nil {
		return nil, ErrBoundary
	}
	endpoint, ok := pilotingress.ValidUpstream(pin.Endpoint)
	if !ok {
		return nil, ErrBoundary
	}
	roots := x509.NewCertPool()
	roots.AddCert(current)
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1", VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) != 1 || hashBytes(s.PeerCertificates[0].Raw) != pin.Installed {
			return ErrBoundary
		}
		return nil
	}}}
	conn, e := d.DialContext(ctx, "tcp4", endpoint.String())
	if e != nil {
		return nil, ErrBoundary
	}
	state := conn.(*tls.Conn).ConnectionState()
	conn.Close()
	publicWebhook, e := observePublicWebhook(ctx, r.Plan, cfg, time.Now().UTC())
	if e != nil {
		return nil, ErrBoundary
	}
	callback, e := observeMetadataCallback(ctx, r.Plan, cfg, time.Now().UTC())
	if e != nil {
		return nil, ErrBoundary
	}
	again, pub2, priv2, e := process()
	initial2, active2, _, expiry2, ce := readConfigs()
	if e != nil || ce != nil || again != start || pub2 != pub || priv2 != priv || !bytes.Equal(initial, initial2) || !bytes.Equal(active, active2) || !expiry.Equal(expiry2) {
		return nil, ErrBoundary
	}
	observed := time.Now().UTC()
	out := postTerminalUpstreamEvidence{Version: "managed-post-terminal-upstream-trust/v1", NativeRenewalSHA256: r.Digest(), GatewaySuccessorSHA256: o.GatewaySuccessorSHA256, EnrolledObservationSHA256: stockRenewalDigest(o), Endpoint: endpoint.String(), Generation: o.Generation, PreviousConfigSHA256: pin.PreviousConfigSHA256, InstalledConfigSHA256: hashBytes(active), PreviousConfigPath: in.PreviousConfig, InitialConfigPath: in.InitialConfig, InstalledConfigPath: in.InstalledConfig, InitialConfig: initial, ActiveConfig: active, LeaseExpiresAt: expiry, PreviousLeafSHA256: pin.Previous, CurrentLeafSHA256: pin.Installed, KeySHA256: pin.KeySHA256, LeafDER: state.PeerCertificates[0].Raw, IngressPID: in.IngressPID, IngressStart: start, IngressExecutableSHA256: pin.IngressExecutableSHA256, PublicListenerIdentity: pub, PrivateListenerIdentity: priv, ObservedAt: observed, PublicWebhook: publicWebhook, MetadataCallback: callback}
	raw, e := json.Marshal(out)
	if e != nil || !validPostTerminalUpstreamEvidence(raw, o, r, observed) {
		return nil, ErrBoundary
	}
	return raw, nil
}
func validIngressListenerIdentity(s string, pid int, start uint64, exe string) bool {
	p := strings.Split(s, ":")
	if len(p) != 6 || p[0] != strconv.Itoa(pid) || p[1] != strconv.FormatUint(start, 10) || p[5] != exe {
		return false
	}
	for _, v := range p[2:5] {
		n, e := strconv.ParseUint(v, 10, 64)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != v {
			return false
		}
	}
	return true
}

func validPostTerminalUpstreamEvidence(raw []byte, o enrolledObservation, r admission.DIRRenewalReceipt, now time.Time) bool {
	var e postTerminalUpstreamEvidence
	if !r.ValidPostTerminalTransition() || len(r.Plan.PostTerminalTrustPins) != 1 || gatewayrpc.Decode(bytes.NewReader(raw), &e) != nil {
		return false
	}
	var compact bytes.Buffer
	canonical, err := json.Marshal(e)
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return false
	}
	return validPostTerminalUpstreamPin(e, o, r.Plan.PostTerminalTrustPins[0], r.Digest(), r.Applied, now) && validPhysicalPublicWebhook(e.PublicWebhook, r.Plan, now, e.ActiveConfig) && validPhysicalMetadataCallback(e.MetadataCallback, r.Plan, e.ActiveConfig)
}

func validPostTerminalUpstreamPin(e postTerminalUpstreamEvidence, o enrolledObservation, pin admission.PostTerminalTrustPin, renewal string, applied, now time.Time) bool {
	_, last, ok := restartReviewTimes(o, now)
	if !ok || !e.ObservedAt.After(last) || !e.ObservedAt.After(applied) || e.ObservedAt.After(now) || now.Sub(e.ObservedAt) > 15*time.Minute || e.Version != "managed-post-terminal-upstream-trust/v1" || e.NativeRenewalSHA256 != renewal || e.NativeRenewalSHA256 != o.PostTerminalRenewalSHA256 || e.GatewaySuccessorSHA256 != o.GatewaySuccessorSHA256 || e.EnrolledObservationSHA256 != stockRenewalDigest(o) || e.Endpoint != pin.Endpoint || e.Generation != o.Generation || e.PreviousConfigSHA256 != pin.PreviousConfigSHA256 || e.InstalledConfigSHA256 != hashBytes(e.ActiveConfig) || e.PreviousLeafSHA256 != pin.Previous || e.CurrentLeafSHA256 != pin.Installed || e.KeySHA256 != pin.KeySHA256 || e.IngressPID <= 1 || e.IngressStart == 0 || e.IngressExecutableSHA256 != pin.IngressExecutableSHA256 || !validIngressListenerIdentity(e.PublicListenerIdentity, e.IngressPID, e.IngressStart, e.IngressExecutableSHA256) || !validIngressListenerIdentity(e.PrivateListenerIdentity, e.IngressPID, e.IngressStart, e.IngressExecutableSHA256) || e.PublicListenerIdentity == e.PrivateListenerIdentity {
		return false
	}
	for _, path := range []string{e.PreviousConfigPath, e.InitialConfigPath, e.InstalledConfigPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return false
		}
	}
	if e.PreviousConfigPath == e.InstalledConfigPath || e.PreviousConfigPath == e.InitialConfigPath {
		return false
	}
	cfg, expiry, ok := postTerminalIngressLease(e.InitialConfig, e.ActiveConfig, pin, now)
	if !ok || !expiry.Equal(e.LeaseExpiresAt) || cfg.Controller != o.Generation.ControllerUUID || !now.Before(expiry) {
		return false
	}
	for _, listen := range []string{cfg.PublicListen, cfg.PrivateListen} {
		x, e := netip.ParseAddrPort(listen)
		if e != nil || !x.Addr().Is4() || x.String() != listen || x.Port() == 0 {
			return false
		}
	}
	c, err := x509.ParseCertificate(e.LeafDER)
	if err != nil || !c.IsCA || !bytes.Equal(c.RawSubject, c.RawIssuer) || c.CheckSignatureFrom(c) != nil || c.VerifyHostname("127.0.0.1") != nil || hashBytes(c.Raw) != pin.Installed || hashBytes(c.RawSubjectPublicKeyInfo) != pin.KeySHA256 || !c.NotAfter.Equal(pin.ValidUntil) || e.ObservedAt.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return false
	}
	return true
}
func postTerminalReviewerKey(r admission.DIRRenewalReceipt) ed25519.PublicKey {
	if !r.ValidPostTerminalTransition() {
		return nil
	}
	lock := r.Plan.PostTerminal.GatewaySuccessorExclusion
	b, e := hex.DecodeString(lock.ReviewPublicKey)
	if e != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// Offline reviewer separately attests actual physical evidence; no physical
// host holds this private key and no guest-local PID/path is presumed.
func SignPostTerminalUpstreamObservation(key ed25519.PrivateKey, raw, receipt, report []byte) ([]byte, error) {
	var o enrolledObservation
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(report), &o) != nil {
		return nil, ErrBoundary
	}
	r, e := decodePostTerminalReceipt(receipt, o.PostTerminalRenewalSHA256)
	if e != nil || !bytes.Equal(key.Public().(ed25519.PublicKey), postTerminalReviewerKey(r)) || !validPostTerminalUpstreamEvidence(raw, o, r, time.Now().UTC()) {
		return nil, ErrBoundary
	}
	return ed25519.Sign(key, append([]byte(postTerminalUpstreamDomain), raw...)), nil
}
func postTerminalUpstreamReview(raw, sig, writer []byte, o enrolledObservation, now time.Time) (postTerminalUpstreamEvidence, error) {
	var zero postTerminalUpstreamEvidence
	if !postTerminalObservationPinned(o) {
		if len(raw) != 0 || len(sig) != 0 {
			return zero, ErrBoundary
		}
		return zero, nil
	}
	var w admission.PilotWriterObservation
	if decodeEnrolledWriter(writer, &w) != nil || !postTerminalWriterValid(w, o) {
		return zero, ErrBoundary
	}
	r := *w.Prospective.PostTerminalRenewal
	key := postTerminalReviewerKey(r)
	if len(key) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, append([]byte(postTerminalUpstreamDomain), raw...), sig) || !validPostTerminalUpstreamEvidence(raw, o, r, now) || gatewayrpc.Decode(bytes.NewReader(raw), &zero) != nil {
		return postTerminalUpstreamEvidence{}, ErrBoundary
	}
	return zero, nil
}

func applyPostTerminalUpstreamApproval(p *pilotApproval, raw, sig, writer []byte, now time.Time) (time.Time, error) {
	deadline := p.WriterObservedAt.Add(15 * time.Minute)
	e, err := postTerminalUpstreamReview(raw, sig, writer, p.Observation, now)
	if err != nil {
		return time.Time{}, ErrBoundary
	}
	if !postTerminalObservationPinned(p.Observation) {
		return deadline, nil
	}
	p.UpstreamTrustEvidenceSHA256 = hashBytes(append(append([]byte(nil), raw...), sig...))
	p.UpstreamLeaseConfigSHA256 = e.InstalledConfigSHA256
	p.UpstreamLeaseExpiresAt = e.LeaseExpiresAt.UTC().Format(time.RFC3339Nano)
	if x := e.ObservedAt.Add(15 * time.Minute); x.Before(deadline) {
		deadline = x
	}
	if e.LeaseExpiresAt.Before(deadline) {
		deadline = e.LeaseExpiresAt
	}
	return deadline, nil
}

// Accepted signed route reviews commit a monotone lease floor. A fresh
// independently signed observation can advance ONLY this exact expiration;
// it cannot revert an already committed lease hash or expiry.
func monotonePostTerminalLease(old, new pilotApproval) bool {
	if old.UpstreamLeaseExpiresAt == "" && old.UpstreamLeaseConfigSHA256 == "" {
		return true
	}
	a, e := time.Parse(time.RFC3339Nano, old.UpstreamLeaseExpiresAt)
	b, be := time.Parse(time.RFC3339Nano, new.UpstreamLeaseExpiresAt)
	return e == nil && be == nil && digest.MatchString(old.UpstreamLeaseConfigSHA256) && digest.MatchString(new.UpstreamLeaseConfigSHA256) && !b.Before(a) && (!b.Equal(a) || old.UpstreamLeaseConfigSHA256 == new.UpstreamLeaseConfigSHA256)
}
func postTerminalWriterLimit(o enrolledObservation) int64 {
	if postTerminalObservationPinned(o) {
		return admission.PostTerminalProofMaxBytes
	}
	return 1 << 20
}
