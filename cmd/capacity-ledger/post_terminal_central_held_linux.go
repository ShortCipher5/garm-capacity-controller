//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func (c renewalConfig) hasRenewalRoleFiles(role string) bool {
	return c.Files[role].Installed != "" || c.hasHeldHostObserverSourcePair(role) || c.hasHeldCentralRoleSourcePair(role) || role == metadataCallbackRenewalRole && c.hasHeldMetadataCallbackSourcePair()
}

// Only these three roles have no original executable recipe of their own in
// the reviewed held central custody. The actual manifest is not a replacement
// configuration, and a present but incomplete role-specific pair is refused.
var centralHeldRecords = map[string]string{
	"allocator":                            "/roles/allocator/allocator-writer-client",
	"operator":                             "/roles/operator/operator-writer-client",
	"external-client/gateway-stock-reader": "/roles/gateway/gateway-stock-reader",
}

func centralHeldRolePath(role, kind, path string) bool {
	if filepath.Clean(path) != path || !filepath.IsAbs(path) {
		return false
	}
	name := filepath.Base(centralHeldRecords[role])
	filename := name + ".pem"
	if kind == "issuer" {
		filename = name + ".ca.pem"
	}
	parts := strings.Split(path, "/")
	stage := ""
	if role == "external-client/gateway-stock-reader" {
		if len(parts) != 5 || parts[1] != "etc" || parts[2] != "garm-gateway" || parts[4] != filename {
			return false
		}
		stage = parts[3]
	} else {
		if len(parts) != 6 || parts[1] != "etc" || parts[3] != role || parts[5] != filename {
			return false
		}
		stage = parts[4]
		if parts[2] != "garm-pilot-"+strings.TrimPrefix(stage, "tls-pilot-") {
			return false
		}
	}
	suffix, ok := strings.CutPrefix(stage, "tls-pilot-")
	decoded, err := hex.DecodeString(suffix)
	return ok && err == nil && len(decoded) == 4 && hex.EncodeToString(decoded) == suffix
}

// These are ordinary exact signed role-source rows under the existing
// central-held alias, not a new reference type. No arbitrary alias, field,
// role or unsigned source is accepted to replace a required role file.
func centralHeldRolePair(role string, sources []admission.PostTerminalRoleSource, review *admission.PostTerminalHeldGatewayReview, digest string) (admission.PostTerminalRoleSource, admission.PostTerminalRoleSource, bool) {
	base := centralHeldRecords[role]
	var leaf, issuer admission.PostTerminalRoleSource
	if base == "" || review == nil || review.Host != "host-b" || digest == "" ||
		review.RoleSourcesSHA256 != admission.PostTerminalRoleSourcesDigest(sources) {
		return leaf, issuer, false
	}
	if role == "external-client/gateway-stock-reader" {
		seen := map[string]bool{}
		for _, ref := range review.TLSReferences {
			if ref.Field != "/garm/tls/certificate" && ref.Field != "/garm/tls/ca" {
				continue
			}
			if ref.Role != role || seen[ref.Field] || ref.Field == "/garm/tls/certificate" && ref.Kind != "leaf" || ref.Field == "/garm/tls/ca" && ref.Kind != "issuer" {
				return leaf, issuer, false
			}
			seen[ref.Field] = true
		}
		if len(seen) != 2 {
			return leaf, issuer, false
		}
	}
	for _, ref := range sources {
		if ref.Role != role {
			continue
		}
		if ref.Source != review.Host || ref.SnapshotAlias != "central-held" || ref.Reference != "" ||
			ref.ConfigSHA256 != digest || ref.ConfigBaseDir != "" || ref.PreviousBundleSHA256 != "" ||
			ref.SourceBootID != "" || ref.SourceHostIdentitySHA256 != "" || !centralHeldRolePath(role, ref.Kind, ref.CertificatePath) {
			return leaf, issuer, false
		}
		switch ref.Kind {
		case "leaf":
			if leaf.Role != "" || ref.ConfigField != base+"/tls/certificate" {
				return leaf, issuer, false
			}
			leaf = ref
		case "issuer":
			if issuer.Role != "" || ref.ConfigField != base+"/tls/ca" {
				return leaf, issuer, false
			}
			issuer = ref
		default:
			return leaf, issuer, false
		}
	}
	return leaf, issuer, leaf.Role != "" && issuer.Role != "" && filepath.Dir(leaf.CertificatePath) == filepath.Dir(issuer.CertificatePath)
}

func centralHeldRoleRecord(doc any, role string, leaf, issuer admission.PostTerminalRoleSource, pin admission.RenewalPin) bool {
	obj, ok := doc.(map[string]any)
	if !ok || len(obj) != 3 || obj["host"] != "b" || obj["status"] != "held-central-local-service-owned-not-activated" ||
		!roleSourceValue(doc, leaf) || !roleSourceValue(doc, issuer) || pin.Role != role ||
		pin.Previous == "" || pin.PreviousCA == "" || pin.LeafKey == "" || leaf.PreviousDER != pin.Previous || issuer.PreviousDER != pin.PreviousCA {
		return false
	}
	record := centralHeldRecords[role]
	parts := strings.Split(strings.TrimPrefix(record, "/"), "/")
	roles, rok := obj["roles"].(map[string]any)
	group, gok := roles[parts[1]].(map[string]any)
	entry, eok := group[parts[2]].(map[string]any)
	tls, tok := entry["tls"].(map[string]any)
	key, kok := tls["key"].(string)
	return rok && gok && eok && len(entry) == 4 && tok && len(tls) == 3 && kok && key != "" &&
		entry["purpose"] == "sslclient" && entry["leaf_sha256"] == pin.Previous && entry["spki_sha256"] == pin.LeafKey
}

// The request preflight has already authenticated the held-gateway review.
// Recheck the exact unchanged private snapshot and role pointers on the
// exceptional path; checkFiles later verifies the original certificate pins.
func (c renewalConfig) hasHeldCentralRoleSourcePair(role string) bool {
	if c.PostTerminal == nil || c.Reboot != nil || c.PostTerminalHeldGateway == nil || centralHeldRecords[role] == "" {
		return false
	}
	if _, present := c.Files[role]; present {
		return false
	}
	pair := c.Files["central-held"]
	previous, err := securefiles.Read(pair.Previous, 1<<20)
	installed, err2 := securefiles.Read(pair.Installed, 1<<20)
	if err != nil || err2 != nil || !bytes.Equal(previous, installed) {
		return false
	}
	leaf, issuer, ok := centralHeldRolePair(role, c.PostTerminalRoleSources, &c.PostTerminalHeldGateway.Review, bytesDigest(previous))
	if !ok {
		return false
	}
	doc, err := roleDocument(previous, nil)
	if err != nil {
		return false
	}
	// Use the actual supplied public old certs here, not a derived CSR/key or
	// manufactured manifest pins. The native planner verifies their chain.
	cert, ok := c.certificate(role)
	old, lok := publicCertificate(cert.Previous)
	ca, iok := publicCertificate(cert.PreviousCA)
	if !ok || !lok || !iok || old.CheckSignatureFrom(ca) != nil {
		return false
	}
	pin := admission.RenewalPin{Role: role, Previous: bytesDigest(old.Raw), PreviousCA: bytesDigest(ca.Raw), LeafKey: bytesDigest(old.RawSubjectPublicKeyInfo)}
	return centralHeldRoleRecord(doc, role, leaf, issuer, pin)
}

func (c renewalConfig) checkOmittedCentralHeldRoles(doc any, digest string, p admission.DIRRenewalPlan) bool {
	if c.PostTerminal == nil {
		return p.PostTerminal == nil // legacy held-manifest validation does not use the alias exception.
	}
	for _, cert := range c.Certificates {
		role := cert.Role
		if centralHeldRecords[role] == "" || c.Files[role].Installed != "" {
			continue
		}
		if _, present := c.Files[role]; present {
			return false
		}
		if c.PostTerminalHeldGateway == nil || p.PostTerminal == nil || p.Reboot != nil ||
			p.PostTerminalHeldGateway == nil || !reflect.DeepEqual(c.PostTerminalHeldGateway.Review, *p.PostTerminalHeldGateway) {
			return false
		}
		leaf, issuer, ok := centralHeldRolePair(role, p.PostTerminalRoleSources, p.PostTerminalHeldGateway, digest)
		if !ok || !centralHeldRoleRecord(doc, role, leaf, issuer, pinFor(p, role)) {
			return false
		}
	}
	return true
}
