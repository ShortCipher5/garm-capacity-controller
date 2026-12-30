//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pilotingress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"path/filepath"
	"reflect"
	"time"
)

// The physically measured, directly pinned self-signed upstream ingress
// anchor is not a CA-signed service credential, and grants no writer role.
type PostTerminalTrustAnchor struct {
	Role                           string `json:"role"`
	Endpoint                       string `json:"endpoint"`
	IngressExecutableSHA256        string `json:"ingress_executable_sha256"`
	PreviousConfigCertificatePath  string `json:"previous_config_certificate_path"`
	InstalledConfigCertificatePath string `json:"installed_config_certificate_path"`
	PreviousConfig                 string `json:"previous_config"`
	InstalledConfig                string `json:"installed_config"`
	Previous                       string `json:"previous"`
	Installed                      string `json:"installed"`
}
type PostTerminalTrustPin struct {
	Role, Previous, Installed, KeySHA256                                    string
	Endpoint, PreviousConfigCertificatePath, InstalledConfigCertificatePath string
	PreviousConfigSHA256, InstalledConfigSHA256, IngressExecutableSHA256    string
	PreviousIngressExpiresAt, IngressExpiresAt                              time.Time
	PreviousValidUntil, ValidUntil                                          time.Time
	PublicCertificate                                                       string `json:",omitempty"`
}

func bindPostTerminalTrustAnchors(req DIRRenewalRequest, p *DIRRenewalPlan, now time.Time, fence string) error {
	// Exactly the single independently identified expired anchor. Other trust
	// changes require separate measured review, not generic aliases.
	if len(req.PostTerminalTrustAnchors) != 1 || p.PostTerminal == nil {
		return ErrRenewal
	}
	a := req.PostTerminalTrustAnchors[0]
	if a.Role != "upstream-stock-ingress" || !nonZeroDigest(a.IngressExecutableSHA256) || !validPostTerminalUpstream(a.Endpoint, a.PreviousConfigCertificatePath, a.InstalledConfigCertificatePath) {
		return ErrRenewal
	}
	old, e := readRenewalCertificate(a.Previous)
	next, nerr := readRenewalCertificate(a.Installed)
	if e != nil || nerr != nil || !old.IsCA || !next.IsCA || !bytes.Equal(old.RawSubject, old.RawIssuer) ||
		!bytes.Equal(next.RawSubject, next.RawIssuer) || old.CheckSignatureFrom(old) != nil || next.CheckSignatureFrom(next) != nil ||
		!bytes.Equal(old.RawSubjectPublicKeyInfo, next.RawSubjectPublicKeyInfo) || !sameRenewalScope(old, next, true, false) ||
		old.VerifyHostname("127.0.0.1") != nil || next.VerifyHostname("127.0.0.1") != nil || now.Before(old.NotAfter) || now.Before(next.NotBefore) || !next.NotAfter.After(*p.PostTerminalValidThrough) {
		return ErrRenewal
	}
	previousConfigSHA, installedConfigSHA, oldExpires, newExpires, e := verifyPostTerminalTrustConfigs(a, p.Original.Spec.ControllerID, evidenceDigest(old.Raw), evidenceDigest(next.Raw), now)
	if e != nil {
		return e
	}
	oldConfig, oldErr := securefiles.Read(a.PreviousConfig, 1<<20)
	newConfig, newErr := securefiles.Read(a.InstalledConfig, 1<<20)
	if oldErr != nil || newErr != nil || evidenceDigest(oldConfig) != previousConfigSHA || evidenceDigest(newConfig) != installedConfigSHA {
		return ErrRenewal
	}
	public, publicOK := physicalPublicCertificate(oldConfig)
	nextPublic, nextPublicOK := physicalPublicCertificate(newConfig)
	if !publicOK || !nextPublicOK || public != nextPublic {
		return ErrRenewal
	}
	p.PostTerminalTrustPins = []PostTerminalTrustPin{{PublicCertificate: public, Role: a.Role, Endpoint: a.Endpoint, IngressExecutableSHA256: a.IngressExecutableSHA256, PreviousIngressExpiresAt: oldExpires, IngressExpiresAt: newExpires, PreviousConfigSHA256: previousConfigSHA, InstalledConfigSHA256: installedConfigSHA, PreviousConfigCertificatePath: a.PreviousConfigCertificatePath, InstalledConfigCertificatePath: a.InstalledConfigCertificatePath, Previous: evidenceDigest(old.Raw), Installed: evidenceDigest(next.Raw), KeySHA256: renewalKeyDigest(old.PublicKey), PreviousValidUntil: old.NotAfter.UTC(), ValidUntil: next.NotAfter.UTC()}}
	if !p.validPostTerminalTrustPins(now) || p.PostTerminalTrustPins[0].KeySHA256 == fence {
		return ErrRenewal
	}
	return nil
}

func (p DIRRenewalPlan) validPostTerminalTrustPins(at time.Time) bool {
	if p.PostTerminal == nil || p.PostTerminalValidThrough == nil || len(p.PostTerminalTrustPins) != 1 {
		return false
	}
	a := p.PostTerminalTrustPins[0]
	fence, _ := hex.DecodeString(p.PostTerminalFencePublicKey)
	if a.Role != "upstream-stock-ingress" || (a.PublicCertificate != "" && !measuredPublicPath(a.PublicCertificate)) || !validPostTerminalUpstream(a.Endpoint, a.PreviousConfigCertificatePath, a.InstalledConfigCertificatePath) || !nonZeroDigest(a.Previous) || !nonZeroDigest(a.Installed) || a.Installed == a.Previous ||
		!nonZeroDigest(a.IngressExecutableSHA256) || a.PreviousIngressExpiresAt.IsZero() || a.PreviousIngressExpiresAt.After(at) || !pilotingress.ValidExpiry(at, a.IngressExpiresAt) || !nonZeroDigest(a.PreviousConfigSHA256) || !nonZeroDigest(a.InstalledConfigSHA256) || a.PreviousConfigSHA256 == a.InstalledConfigSHA256 || !nonZeroDigest(a.KeySHA256) || a.KeySHA256 == p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 ||
		a.KeySHA256 == GatewaySuccessorReviewKeySHA256(ed25519.PublicKey(fence)) || a.PreviousValidUntil.IsZero() ||
		at.Before(a.PreviousValidUntil) || !a.ValidUntil.After(*p.PostTerminalValidThrough) {
		return false
	}
	for _, pin := range p.Pins {
		if a.KeySHA256 == pin.LeafKey || a.KeySHA256 == pin.PreviousCAKey || a.KeySHA256 == pin.InstalledCAKey ||
			a.Previous == pin.Previous || a.Previous == pin.Installed || a.Previous == pin.PreviousCA || a.Previous == pin.InstalledCA ||
			a.Installed == pin.Previous || a.Installed == pin.Installed || a.Installed == pin.PreviousCA || a.Installed == pin.InstalledCA {
			return false
		}
	}
	return true
}

func validPostTerminalUpstream(endpoint, oldPath, newPath string) bool {
	_, ok := pilotingress.ValidUpstream(endpoint)
	return ok && oldPath != newPath && filepath.IsAbs(oldPath) && filepath.Clean(oldPath) == oldPath && filepath.IsAbs(newPath) && filepath.Clean(newPath) == newPath && len(oldPath) < 4096 && len(newPath) < 4096
}

// Native transaction pins the exact old and staged ingress config bytes. The
// CLI independently rejects duplicate JSON keys and compares all values;
// this direct API also checks scope and permits just two root substitutions.
func verifyPostTerminalTrustConfigs(a PostTerminalTrustAnchor, controller, oldPin, newPin string, now time.Time) (string, string, time.Time, time.Time, error) {
	previous, e := securefiles.Read(a.PreviousConfig, 1<<20)
	installed, ie := securefiles.Read(a.InstalledConfig, 1<<20)
	if e != nil || ie != nil {
		return "", "", time.Time{}, time.Time{}, ErrRenewal
	}
	var p, n map[string]any
	if json.Unmarshal(previous, &p) != nil || json.Unmarshal(installed, &n) != nil || p["Controller"] != controller || p["Upstream"] != a.Endpoint || p["StockCertificate"] != a.PreviousConfigCertificatePath || p["StockFingerprint"] != oldPin {
		return "", "", time.Time{}, time.Time{}, ErrRenewal
	}
	oldExpiry, o := p["ExpiresAt"].(string)
	newExpiry, nok := n["ExpiresAt"].(string)
	oldExpires, oe := time.Parse(time.RFC3339, oldExpiry)
	newExpires, ne := time.Parse(time.RFC3339, newExpiry)
	if !o || !nok || oe != nil || ne != nil || oldExpires.UTC().Format(time.RFC3339) != oldExpiry || newExpires.UTC().Format(time.RFC3339) != newExpiry || oldExpires.After(now) || !pilotingress.ValidExpiry(now, newExpires) {
		return "", "", time.Time{}, time.Time{}, ErrRenewal
	}
	p["ExpiresAt"] = newExpiry
	p["StockCertificate"] = a.InstalledConfigCertificatePath
	p["StockFingerprint"] = newPin
	if !reflect.DeepEqual(p, n) {
		return "", "", time.Time{}, time.Time{}, ErrRenewal
	}
	return evidenceDigest(previous), evidenceDigest(installed), oldExpires, newExpires, nil
}
