//go:build linux

package admission

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

var ErrRenewal = errors.New("dormant DIR renewal refused")

// Public certificates only. Historical certificates identify the exact pins.
// They are never used as TLS credentials or trust roots for a live connection.
type RenewalCertificate struct {
	Role        string `json:"role"`
	Previous    string `json:"previous"`
	PreviousCA  string `json:"previous_ca"`
	Installed   string `json:"installed"`
	InstalledCA string `json:"installed_ca"`
}

type RenewalPin struct {
	Role        string    `json:"role"`
	Previous    string    `json:"previous_sha256"`
	PreviousCA  string    `json:"previous_ca_sha256"`
	Installed   string    `json:"installed_sha256"`
	InstalledCA string    `json:"installed_ca_sha256"`
	ValidUntil  time.Time `json:"valid_until"`
	// Omit absent fields to preserve the signed encoding of earlier receipts.
	LeafKey        string `json:"leaf_spki_sha256,omitempty"`
	PreviousCAKey  string `json:"previous_ca_spki_sha256,omitempty"`
	InstalledCAKey string `json:"installed_ca_spki_sha256,omitempty"`
}

// Compare normalized public keys independently of the DER identities used
// for authorization. A reissued CA certificate may still use another role's key.
func renewalKeyDigest(key any) string {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return ""
	}
	return evidenceDigest(der)
}

// A service key belongs to one role. Both CA keys belong to the original
// issuer domain, which can cover several leaves. Check both generations
// together so that moving a retired key between domains is also refused.
func separateRenewalKeys(pins []RenewalPin, fence string) bool {
	owners := map[string]string{}
	claim := func(key, owner string) bool {
		if !nonZeroDigest(key) || key == fence || owners[key] != "" && owners[key] != owner {
			return false
		}
		owners[key] = owner
		return true
	}
	for _, p := range pins {
		if !claim(p.LeafKey, "leaf/"+p.Role) || !claim(p.PreviousCAKey, "issuer/"+p.PreviousCA) ||
			!claim(p.InstalledCAKey, "issuer/"+p.PreviousCA) {
			return false
		}
	}
	return len(pins) != 0
}

func readRenewalCertificate(path string) (*x509.Certificate, error) {
	raw, err := securefiles.Read(path, 64<<10)
	if err != nil || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, ErrRenewal
	}
	block, rest := pem.Decode(raw)
	if bytes.Count(raw, []byte("-----BEGIN ")) != 1 || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrRenewal
	}
	return x509.ParseCertificate(block.Bytes)
}

// Compare encoded extensions, including unknown ones. Only key identifiers
// may change with the issuer key. Extension ordering has no significance.
func sameRenewalScope(old, next *x509.Certificate, issuer, issuerChanged bool) bool {
	if !bytes.Equal(old.RawSubject, next.RawSubject) || !bytes.Equal(old.RawIssuer, next.RawIssuer) ||
		old.IsCA != issuer || next.IsCA != issuer || (!issuer && !bytes.Equal(old.RawSubjectPublicKeyInfo, next.RawSubjectPublicKeyInfo)) ||
		len(old.Extensions) != len(next.Extensions) {
		return false
	}
	for _, e := range old.Extensions {
		matched := false
		for _, n := range next.Extensions {
			if !e.Id.Equal(n.Id) || e.Critical != n.Critical {
				continue
			}
			matched = bytes.Equal(e.Value, n.Value) || (issuerChanged && !e.Critical && (e.Id.String() == "2.5.29.35" || issuer && e.Id.String() == "2.5.29.14"))
			break
		}
		if !matched {
			return false
		}
	}
	return true
}

func (r RenewalCertificate) inspect(now time.Time, server bool) (RenewalPin, error) {
	var p RenewalPin
	old, err := readRenewalCertificate(r.Previous)
	if err != nil {
		return p, ErrRenewal
	}
	ca, err := readRenewalCertificate(r.PreviousCA)
	if err != nil {
		return p, ErrRenewal
	}
	leaf, err := readRenewalCertificate(r.Installed)
	if err != nil {
		return p, ErrRenewal
	}
	root, err := readRenewalCertificate(r.InstalledCA)
	if err != nil {
		return p, ErrRenewal
	}
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	oldKey, newKey := renewalKeyDigest(ca.PublicKey), renewalKeyDigest(root.PublicKey)
	if !sameRenewalScope(old, leaf, false, oldKey != newKey) || !sameRenewalScope(ca, root, true, oldKey != newKey) ||
		!bytes.Equal(old.RawIssuer, ca.RawSubject) || !bytes.Equal(ca.RawIssuer, ca.RawSubject) ||
		old.CheckSignatureFrom(ca) != nil || ca.CheckSignatureFrom(ca) != nil || root.CheckSignatureFrom(root) != nil ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{usage}) || len(leaf.UnknownExtKeyUsage) != 0 ||
		len(leaf.AuthorityKeyId) > 0 && !bytes.Equal(leaf.AuthorityKeyId, root.SubjectKeyId) ||
		bytes.Equal(leaf.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
		return p, ErrRenewal
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	chains, err := leaf.Verify(x509.VerifyOptions{CurrentTime: now, Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 || !chains[0][1].Equal(root) {
		return p, ErrRenewal
	}
	end := leaf.NotAfter
	if root.NotAfter.Before(end) {
		end = root.NotAfter
	}
	if !now.Before(end) {
		return p, ErrRenewal
	}
	return RenewalPin{
		Role: r.Role, Previous: evidenceDigest(old.Raw), PreviousCA: evidenceDigest(ca.Raw),
		Installed: evidenceDigest(leaf.Raw), InstalledCA: evidenceDigest(root.Raw), ValidUntil: end.UTC(),
		LeafKey: renewalKeyDigest(leaf.PublicKey), PreviousCAKey: oldKey, InstalledCAKey: newKey,
	}, nil
}

// MetadataCallbackRenewalRole is the private server of the physical pilot
// ingress. Its renewed leaf retains the original CA, SAN and key; no other
// service or issuer can share its scope.
const MetadataCallbackRenewalRole = "external-server/managed-route-metadata-callback"

// InspectMetadataCallbackRenewal is shared by the native plan and the
// narrowly typed physical-config CLI exception. A still-valid old leaf may
// be renewed before it ages out, but the exact dedicated issuer is immutable.
func InspectMetadataCallbackRenewal(r RenewalCertificate, now time.Time) (RenewalPin, error) {
	if r.Role != MetadataCallbackRenewalRole {
		return RenewalPin{}, ErrRenewal
	}
	p, err := r.inspect(now, true)
	if err != nil || p.PreviousCA != p.InstalledCA || p.PreviousCAKey != p.InstalledCAKey {
		return RenewalPin{}, ErrRenewal
	}
	if p.Previous != p.Installed {
		previous, pe := readRenewalCertificate(r.Previous)
		installed, ie := readRenewalCertificate(r.Installed)
		if pe != nil || ie != nil || evidenceDigest(previous.Raw) != p.Previous || evidenceDigest(installed.Raw) != p.Installed ||
			!installed.NotAfter.After(previous.NotAfter) || installed.NotBefore.Before(previous.NotBefore) {
			return RenewalPin{}, ErrRenewal
		}
	}
	return p, nil
}

// Returning pointers keeps the set of editable fields explicit. Everything
// else (including workload, stock source and host scope) is copied unchanged.
func renewalRoles(spec *Tier1ActivationSpec) map[string]*string {
	roles := map[string]*string{"writer": &spec.WriterAuthorityID, "gateway": &spec.GatewayClientLeaf, "allocator": &spec.AllocatorClientLeaf, "operator": &spec.OperatorClientLeaf}
	for i := range spec.BirthScopes {
		b := &spec.BirthScopes[i]
		suffix := "/" + b.Scope.PoolID
		roles["birth"+suffix] = &b.BirthClientLeaf
		roles["owner-client"+suffix] = &b.Scope.OwnerClientLeaf
		roles["owner-server"+suffix] = &b.Scope.OwnerServerLeaf
		roles["provider"+suffix] = &b.Authority.ClientFingerprint
		// These roles live outside the writer ledger. Require independent review
		// of their exact pin pairs without granting them any new writer role.
		for _, name := range []string{"guardian", "custody", "reader", "observer"} {
			roles[name+suffix] = nil
		}
	}
	return roles
}

func renewSpec(spec Tier1ActivationSpec, pins []RenewalPin) (Tier1ActivationSpec, error) {
	spec.BirthScopes = slices.Clone(spec.BirthScopes)
	roles := renewalRoles(&spec)
	if len(pins) < len(roles) || len(pins) > 256 {
		return Tier1ActivationSpec{}, ErrRenewal
	}
	// Preserve trust domain boundaries when an original signing key is lost.
	issuers, origins := map[string]string{}, map[string]string{}
	names := map[string]bool{}
	seen := map[string]string{}
	for _, p := range pins {
		if names[p.Role] {
			return Tier1ActivationSpec{}, ErrRenewal
		}
		names[p.Role] = true
		if !nonZeroDigest(p.PreviousCA) || !nonZeroDigest(p.InstalledCA) ||
			issuers[p.PreviousCA] != "" && issuers[p.PreviousCA] != p.InstalledCA ||
			origins[p.InstalledCA] != "" && origins[p.InstalledCA] != p.PreviousCA {
			return Tier1ActivationSpec{}, ErrRenewal
		}
		issuers[p.PreviousCA], origins[p.InstalledCA] = p.InstalledCA, p.PreviousCA
		field, ok := roles[p.Role]
		// Extra transport-only identities cannot become writer principals.
		external := strings.HasPrefix(p.Role, "external-server/") || strings.HasPrefix(p.Role, "external-client/")
		if !ok && (!external || !bindingName(strings.SplitN(p.Role, "/", 2)[1])) || field != nil && *field != p.Previous {
			return Tier1ActivationSpec{}, ErrRenewal
		}
		for _, id := range []string{p.Previous, p.Installed} {
			if !nonZeroDigest(id) || seen[id] != "" && seen[id] != p.Role {
				return Tier1ActivationSpec{}, ErrRenewal
			}
			seen[id] = p.Role
		}
		if field != nil {
			*field = p.Installed
		}
		delete(roles, p.Role)
	}
	if len(roles) != 0 {
		return Tier1ActivationSpec{}, ErrRenewal
	}
	for i := range spec.BirthScopes {
		b := &spec.BirthScopes[i]
		b.Scope.BirthClientLeaf = b.BirthClientLeaf
		b.ReceiptSHA256 = b.digest(spec.LineageID)
	}
	return spec, ValidateTier1ActivationSpec(spec)
}
