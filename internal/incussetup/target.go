// Package incussetup prepares a local Incus daemon on a narrowly supported OS.
// It has no admission, GARM, remote TLS trust, or placement-writing dependency.
package incussetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed recipe.py
var recipe string
var Err = errors.New("Incus setup unavailable; inspect before retrying")
var simpleUser = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,31}$")
var pkgVersion = regexp.MustCompile(`^[0-9][0-9a-zA-Z.+:~-]{0,79}$`)
var simpleVersion = regexp.MustCompile("^[0-9]+[.][0-9]+([.][0-9]+)?([-+][a-zA-Z0-9.+~-]+)?$")
var rootStorageDriver = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type Target struct {
	Address          string              `json:"address"`
	Port             uint16              `json:"port"`
	User             string              `json:"admin_user"`
	HostKey          string              `json:"host_key"`
	AdminFingerprint string              `json:"admin_key_fingerprint"`
	Bootstrap        *ConnectorBootstrap `json:"-"`
}

// BridgeAPTHint is a sanitized, display-only observation of the target's APT
// cache. Even a positive hint does not authenticate Debian metadata, establish
// the complete transaction, or authorize an install.
type BridgeAPTHint struct {
	Status       string `json:"status"`
	Version      string `json:"version,omitempty"`
	Architecture string `json:"architecture,omitempty"`
}

var bridgeAPTHintArchitecture = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (h BridgeAPTHint) valid() bool {
	switch h.Status {
	case "unverified_local_candidate":
		if h.Architecture == "all" || h.Architecture == "any" || h.Architecture == "native" || h.Architecture == "source" {
			return false
		}
		return pkgVersion.MatchString(h.Version) && bridgeAPTHintArchitecture.MatchString(h.Architecture)
	case "local_metadata_unavailable", "additional_changes_require_review":
		return h.Version == "" && h.Architecture == ""
	default:
		return false
	}
}

// ResourceMonitorHint describes only metadata in the fixed collector slot on
// the authenticated inspection host. No code identity, activation, health,
// enrollment authority, or proof of absence is represented.
type ResourceMonitorHint struct {
	State     string `json:"state"`
	Collector string `json:"collector"`
}

func (h ResourceMonitorHint) Valid() bool {
	return h.State == "present_unverified" && h.Collector == Tier2PressureCollector
}

type Report struct {
	CleanBaselineReceipt string               `json:"clean_baseline_receipt,omitempty"`
	ResourceMonitorHint  *ResourceMonitorHint `json:"resource_monitor_hint,omitempty"`
	IncusPreflightReason string               `json:"incus_preflight_reason,omitempty"`
	NativeArchitecture   string               `json:"native_architecture,omitempty"`
	RootStorageDriver    string               `json:"root_storage_driver,omitempty"`
	BridgeAPTHint        *BridgeAPTHint       `json:"bridge_apt_hint,omitempty"`
	DaemonLeaf           []byte               `json:"-"`
	Certificate          string               `json:"server_certificate_sha256,omitempty"`
	Outcome              string               `json:"outcome"`
	State                string               `json:"state"`
	Version              string               `json:"server_version"`
	Nonce                string               `json:"nonce"`
	Eligible             *bool                `json:"placement_eligible"`
}

func (t Target) Valid() bool {
	_, e := hostbootstrap.PublicKey(t.HostKey)
	return (t.Bootstrap == nil || t.Bootstrap.valid()) && e == nil && len(t.HostKey) <= 16384 && t.User != "garm-inventory" && hostbootstrap.IP(t.Address) && t.Port != 0 && simpleUser.MatchString(t.User) && len(t.AdminFingerprint) == 50 && strings.HasPrefix(t.AdminFingerprint, "SHA256:")
}
func RecipeHash() string { return fmt.Sprintf("%x", sha256.Sum256([]byte(recipe))) }
func (t Target) Review(r Report) string {
	b, _ := json.Marshal([]any{"incus-setup/debian13/v1", t, RecipeHash(), t.Bootstrap, r.State, r.Version, r.Nonce})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (r Report) Mutable() bool { return r.State == "missing" || r.State == "pristine" }

// ValidIncusPreflightReason only classifies an observed state. The reason is
// not a plan, does not widen Mutable, and has no role in apply authorization.
func ValidIncusPreflightReason(state, reason string) bool {
	switch state {
	case "missing":
		return reason == "clean_candidate"
	case "pristine":
		return reason == "ready_for_initialization"
	case "configured":
		return reason == "configured_preserve"
	case "pristine_missing_dnsmasq":
		return reason == "bridge_prerequisite_missing"
	case "unsupported":
		return reason == "unsupported_platform" || reason == "unsupported_daemon_version"
	case "manual_review":
		switch reason {
		case "daemon_inactive", "retained_or_partial", "daemon_unavailable", "local_inventory_unknown",
			"bridge_prerequisite_unverified", "no_supported_package_candidate":
			return true
		}
	}
	return false
}

func (r Report) valid(mode, nonce string) bool {
	if r.CleanBaselineReceipt != "" && (mode != "inspect" || r.State != "pristine" || r.Outcome != "observed" || !bridgeCanonicalSHA256(r.CleanBaselineReceipt)) {
		return false
	}
	if r.ResourceMonitorHint != nil && (mode != "inspect" || !r.ResourceMonitorHint.Valid()) {
		return false
	}
	if r.IncusPreflightReason != "" && (mode != "inspect" || !ValidIncusPreflightReason(r.State, r.IncusPreflightReason)) {
		return false
	}
	if r.BridgeAPTHint != nil && (mode != "inspect" || r.State != "pristine_missing_dnsmasq" || !r.BridgeAPTHint.valid()) {
		return false
	}
	if r.Nonce != nonce || r.Eligible == nil || *r.Eligible || len(r.Version) > 80 || (r.State != "missing" && r.Version != "" && !simpleVersion.MatchString(r.Version)) {
		return false
	}
	if r.RootStorageDriver != "" && (mode != "inspect" || r.State != "configured" ||
		!rootStorageDriver.MatchString(r.RootStorageDriver)) {
		return false
	}
	// These optional fields are useful only as a pair on a read-only,
	// pristine missing-helper report. Their absence preserves diagnosis,
	// but cannot establish the identity required for a package review.
	bridgeIdentity := mode == "inspect" && r.State == "pristine_missing_dnsmasq" &&
		(r.Certificate != "" || r.NativeArchitecture != "")
	if r.State == "configured" || bridgeIdentity {
		raw, e := hex.DecodeString(r.Certificate)
		if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != r.Certificate {
			return false
		}
	} else if r.Certificate != "" {
		return false
	}
	if bridgeIdentity {
		if !bridgeInputNativeArchitecture(r.NativeArchitecture) || !bridgeCanonicalSHA256(r.Certificate) {
			return false
		}
	} else if r.NativeArchitecture != "" {
		return false
	}
	switch r.State {
	case "missing":
		if !pkgVersion.MatchString(r.Version) {
			return false
		}
	case "configured", "pristine", "pristine_missing_dnsmasq":
		if r.Version == "" {
			return false
		}
	case "manual_review", "unsupported":
	default:
		return false
	}
	if mode == "inspect" {
		return r.Outcome == "observed"
	}
	return (r.Outcome == "verified" && r.State == "configured") || r.Outcome == "changed" || r.Outcome == "refused"
}

// The normal Go JSON struct decoder case-folds key names and silently takes
// the last occurrence. Do not let its normalization mint an identity pair
// or promote auxiliary observations from an ambiguous wire document.
func exactBridgeInspectionIdentityKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		const monitorKey = "resource_monitor_hint"
		if strings.EqualFold(name, monitorKey) {
			if name != monitorKey || seen[name] || !exactResourceMonitorHintJSON(value) {
				return false
			}
			seen[name] = true
		}
		for _, canonical := range []string{"native_architecture", "server_certificate_sha256", "root_storage_driver", "incus_preflight_reason", "clean_baseline_receipt"} {
			if strings.EqualFold(name, canonical) {
				if name != canonical || seen[name] || len(value) < 3 || value[0] != '"' || value[len(value)-1] != '"' {
					return false
				}
				seen[name] = true
			}
		}
	}
	last, err := d.Token()
	return err == nil && last == json.Delim('}') && d.Decode(new(any)) == io.EOF
}

func exactResourceMonitorHintJSON(value []byte) bool {
	if !uniqueBridgeInputJSONFields(value) {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(value, &fields) != nil || len(fields) != 2 {
		return false
	}
	var hint ResourceMonitorHint
	return json.Unmarshal(fields["state"], &hint.State) == nil &&
		json.Unmarshal(fields["collector"], &hint.Collector) == nil && hint.Valid()
}

type capBuffer struct{ bytes.Buffer }

func (b *capBuffer) Write(p []byte) (int, error) {
	if len(p) > 16384-b.Len() {
		return 0, Err
	}
	return b.Buffer.Write(p)
}
func (t Target) Run(ctx context.Context, key ssh.Signer, previous *Report) (Report, error) {
	return t.run(ctx, key, previous, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
}
func (t Target) run(ctx context.Context, key ssh.Signer, prev *Report, dial func(context.Context, string, string) (net.Conn, error)) (Report, error) {
	return t.runWithClean(ctx, key, prev, nil, dial)
}
func (t Target) runWithClean(ctx context.Context, key ssh.Signer, prev *Report, baseline *CleanBaseline, dial func(context.Context, string, string) (net.Conn, error)) (Report, error) {
	return t.runWithCleanGuard(ctx, key, prev, baseline, dial, nil)
}
func (t Target) runWithCleanGuard(ctx context.Context, key ssh.Signer, prev *Report, baseline *CleanBaseline, dial func(context.Context, string, string) (net.Conn, error), stillAuthorized func(context.Context) bool) (Report, error) {
	return t.runWithSetupReceipt(ctx, key, prev, baseline, dial, stillAuthorized, "", false)
}

func (t Target) runWithSetupReceipt(ctx context.Context, key ssh.Signer, prev *Report, baseline *CleanBaseline, dial func(context.Context, string, string) (net.Conn, error), stillAuthorized func(context.Context) bool, attempt string, recover bool) (Report, error) {
	var z Report
	if ctx == nil || ctx.Err() != nil || !t.Valid() || key == nil || ssh.FingerprintSHA256(key.PublicKey()) != t.AdminFingerprint {
		return z, Err
	}
	mode, state, version := "inspect", "", ""
	if prev != nil {
		if !prev.Mutable() || !prev.valid("inspect", prev.Nonce) || (baseline == nil && prev.CleanBaselineReceipt != "") {
			return z, Err
		}
		mode, state, version = "apply", prev.State, prev.Version
	}
	if attempt != "" && (baseline == nil || t.Bootstrap == nil || !bridgeCanonicalSHA256(attempt) || (prev == nil) != recover) {
		return z, Err
	}

	var clean cleanBaselineWire
	if baseline != nil {
		if !baseline.Valid(time.Now()) || (prev != nil && t.CleanReview(*baseline, *prev) == "") {
			return z, Err
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, baseline.ExpiresAt)
		defer cancel()
		clean.Baseline = *baseline
		if prev != nil {
			clean.ReviewNonce = prev.Nonce
			clean.ReviewReceipt = prev.CleanBaselineReceipt
		}
	}
	n := make([]byte, 32)
	if _, e := rand.Read(n); e != nil {
		return z, Err
	}
	nonce := hex.EncodeToString(n)
	if attempt != "" && !recover {
		nonce = attempt
	}
	address := net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port)))
	guard := func() bool {
		return ctx.Err() == nil && (stillAuthorized == nil || stillAuthorized(ctx)) && ctx.Err() == nil
	}
	if !guard() {
		return z, Err
	}
	conn, e := dial(ctx, "tcp", address)
	if e != nil {
		return z, Err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return z, Err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	host, _ := hostbootstrap.PublicKey(t.HostKey)
	c, ch, rq, e := ssh.NewClientConn(conn, address, &ssh.ClientConfig{User: t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}})
	if e != nil {
		return z, Err
	}
	client := ssh.NewClient(c, ch, rq)
	defer client.Close()
	s, e := client.NewSession()
	if e != nil {
		return z, Err
	}
	defer s.Close()
	// No request field enters a shell command. Both script and command are compiled in.
	wireMode := mode
	if baseline != nil {
		wireMode += "-clean"
	}
	if recover {
		wireMode, mode, state = "recover-clean", "apply", attempt
	}
	wire := []any{wireMode, state, version, nonce}
	if baseline != nil {
		wire = append(wire, clean)
	}

	if t.Bootstrap != nil && mode == "apply" {
		wire = append(wire, map[string]string{"project": t.Bootstrap.Project, "listen": t.Bootstrap.Listen, "fingerprint": t.Bootstrap.Fingerprint, "public_der": t.Bootstrap.PublicDER})
	}
	args, _ := json.Marshal(wire)
	s.Stdin = bytes.NewReader(args)
	out := new(capBuffer)
	s.Stdout = out
	s.Stderr = io.Discard
	command := "/usr/bin/sudo -n /usr/bin/python3 -I -c '" + strings.ReplaceAll(recipe, "'", "'\"'\"'") + "'"
	if !guard() || s.Run(command) != nil {
		return z, Err
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	var wireReply struct {
		Report
		DER string `json:"enrolled_public_der,omitempty"`
	}
	if !exactBridgeInspectionIdentityKeys(out.Bytes()) || dec.Decode(&wireReply) != nil || dec.Decode(new(any)) != io.EOF {
		return Report{}, Err
	}
	z = wireReply.Report
	if wireReply.DER != "" {
		raw, e := base64.StdEncoding.DecodeString(wireReply.DER)
		if mode != "apply" || t.Bootstrap == nil || z.Outcome != "verified" || e != nil || len(raw) == 0 || len(raw) > 8192 || fmt.Sprintf("%x", sha256.Sum256(raw)) != z.Certificate {
			return Report{}, Err
		}
		if _, e = x509.ParseCertificate(raw); e != nil {
			return Report{}, Err
		}
		z.DaemonLeaf = raw
	} else if t.Bootstrap != nil && mode == "apply" && z.Outcome == "verified" {
		return Report{}, Err
	}
	if !z.valid(mode, nonce) || (baseline == nil && z.CleanBaselineReceipt != "") ||
		(baseline != nil && (!baseline.Valid(time.Now()) || mode == "inspect" && !validCleanInspection(z) && !validCleanDiagnostic(z) ||
			mode == "apply" && (z.Outcome != "verified" || z.State != "configured"))) {
		return Report{}, Err
	}
	return z, nil
}
