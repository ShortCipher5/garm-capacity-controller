//go:build linux

package main

import (
	"bytes"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Typed held sources may fulfill the per-certificate file requirement; the
// native plan will independently require the exact original host/boot, both
// aliases, every leaf/issuer pair and all signed source coverage.
func (c renewalConfig) hasHeldHostObserverSourcePair(role string) bool {
	if c.PostTerminal == nil || c.PostTerminalHeldGateway == nil {
		return false
	}
	alias := ""
	seen := map[string]bool{}
	for _, ref := range c.PostTerminalRoleSources {
		if ref.Role != role || ref.Reference != admission.HostHeldObserverReference {
			continue
		}
		if !admission.IsHostHeldObserverAlias(ref.SnapshotAlias) ||
			(alias != "" && alias != ref.SnapshotAlias) || seen[ref.Kind] ||
			(ref.Kind != "leaf" && ref.Kind != "issuer") {
			return false
		}
		alias = ref.SnapshotAlias
		seen[ref.Kind] = true
	}
	pair := c.Files[alias]
	return alias != "" && seen["leaf"] && seen["issuer"] && pair.Previous != "" && pair.Installed != ""
}

// The held host manifests record original prospective custody, not executable
// successor configuration. Only the typed reviewed source aliases may retain
// the original DER fields; ordinary roleDocument rewriting remains unchanged.
func (c renewalConfig) checkHeldHostObserverManifest(alias string, previous, installed []byte, p admission.DIRRenewalPlan) bool {
	if !bytes.Equal(previous, installed) || p.PostTerminal == nil || p.PostTerminalHeldGateway == nil {
		return false
	}
	doc, err := roleDocument(previous, nil)
	obj, ok := doc.(map[string]any)
	if err != nil || !ok || len(obj) != 3 || obj["status"] != "held-local-role-tls-not-activated" {
		return false
	}
	digest := bytesDigest(previous)
	seen := map[string]bool{}
	for _, ref := range p.PostTerminalRoleSources {
		if ref.SnapshotAlias != alias {
			continue
		}
		record, ok := p.HostHeldObserverRecord(ref)
		if !ok || obj["host"] != strings.TrimPrefix(ref.Source, "host-") ||
			ref.ConfigSHA256 != digest || !roleSourceValue(doc, ref) || seen[ref.Role+"/"+ref.Kind] {
			return false
		}
		parts := strings.Split(strings.TrimPrefix(record, "/"), "/")
		roles, rok := obj["roles"].(map[string]any)
		group, gok := roles[parts[1]].(map[string]any)
		entry, eok := group[parts[2]].(map[string]any)
		tls, tok := entry["tls"].(map[string]any)
		key, kok := tls["key"].(string)
		if !rok || !gok || !eok || len(entry) != 4 || !tok || len(tls) != 3 || !kok || key == "" {
			return false
		}
		pin := pinFor(p, ref.Role)
		leaf, lok := sourceValue(doc, record+"/leaf_sha256")
		spki, sok := sourceValue(doc, record+"/spki_sha256")
		purpose, pok := sourceValue(doc, record+"/purpose")
		if !lok || !sok || !pok || purpose != "sslclient" || leaf != pin.Previous || spki != pin.LeafKey {
			return false
		}
		seen[ref.Role+"/"+ref.Kind] = true
	}
	return len(seen) == 6
}
