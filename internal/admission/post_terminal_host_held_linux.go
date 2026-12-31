//go:build linux

package admission

import (
	"encoding/hex"
	"path/filepath"
	"strings"
)

// HostHeldObserverReference identifies the only additional immutable, historical
// host source supported by the original paired post-terminal transition. The
// old host manifests are prospective TLS custody records, not live recipes.
const HostHeldObserverReference = "host-held-observer"

func IsHostHeldObserverAlias(alias string) bool {
	return alias == "host-held" || strings.HasPrefix(alias, "host-held/")
}

func hostHeldObserverRecords(host string) map[string]string {
	if host != "host-a" && host != "host-b" {
		return nil
	}
	suffix := strings.TrimPrefix(host, "host-")
	return map[string]string{
		"external-client/exclusion-observer-" + suffix:    "/roles/observer-exclusion/exclusion-observer-" + suffix,
		"external-client/native-keeper-reader-" + suffix:  "/roles/observer-native-keeper/native-keeper-reader-" + suffix,
		"external-client/storage-keeper-reader-" + suffix: "/roles/observer-storage-keeper/storage-keeper-reader-" + suffix,
	}
}

// HostHeldObserverRecord verifies that a typed role source belongs to the
// exact original commissioned host and boot, not a caller-selected alias.
// The original review did not contain these manifest digests; the fresh
// original-reviewer signed role-source census and both final signatures do.
func (p DIRRenewalPlan) HostHeldObserverRecord(ref PostTerminalRoleSource) (string, bool) {
	if p.PostTerminal == nil || p.Reboot != nil || p.PostTerminalHeldGateway == nil ||
		ref.Reference != HostHeldObserverReference || ref.ConfigBaseDir != "" ||
		!nonZeroDigest(ref.ConfigSHA256) || !routeUUID(ref.SourceBootID) || !nonZeroDigest(ref.SourceHostIdentitySHA256) ||
		ref.PreviousBundleSHA256 != "" {
		return "", false
	}
	var scope Tier1BirthScope
	count := 0
	for _, b := range p.Original.Spec.BirthScopes {
		if ref.SnapshotAlias == "host-held/"+b.Scope.PoolID {
			scope = b
			count++
		}
	}
	if count != 1 || ref.Source != scope.Scope.Host || ref.SourceBootID != scope.BootID ||
		ref.SourceHostIdentitySHA256 != scope.Scope.HostIdentitySHA256 {
		return "", false
	}
	count = 0
	for _, b := range p.PostTerminal.BirthScopes {
		if b.PoolID == scope.Scope.PoolID && b.Host == scope.Scope.Host && b.BirthReceiptSHA256 == scope.ReceiptSHA256 {
			count++
		}
	}
	if count != 1 || !nonZeroDigest(scope.ReceiptSHA256) {
		return "", false
	}
	record := hostHeldObserverRecords(scope.Scope.Host)[ref.Role]
	if record == "" {
		return "", false
	}
	roleName := strings.TrimPrefix(ref.Role, "external-client/")
	var field, filename string
	switch ref.Kind {
	case "leaf":
		field, filename = "/tls/certificate", roleName+".pem"
	case "issuer":
		field, filename = "/tls/ca", roleName+".ca.pem"
	default:
		return "", false
	}
	family := strings.TrimPrefix(strings.Split(record, "/")[2], "observer-")
	root := "/etc/garm-dir-observer-" + family + "/"
	rel, ok := strings.CutPrefix(ref.CertificatePath, root)
	stage, basename, cut := strings.Cut(rel, "/")
	suffix, pilot := strings.CutPrefix(stage, "tls-pilot-")
	decoded, decodeErr := hex.DecodeString(suffix)
	if ref.ConfigField != record+field || !filepath.IsAbs(ref.CertificatePath) || filepath.Clean(ref.CertificatePath) != ref.CertificatePath ||
		!ok || !cut || !pilot || decodeErr != nil || len(decoded) != 4 || hex.EncodeToString(decoded) != suffix || basename != filename {
		return "", false
	}
	for _, pin := range p.Pins {
		if pin.Role == ref.Role {
			if !nonZeroDigest(pin.Previous) || !nonZeroDigest(pin.PreviousCA) || !nonZeroDigest(pin.LeafKey) ||
				ref.Kind == "leaf" && ref.PreviousDER != pin.Previous ||
				ref.Kind == "issuer" && ref.PreviousDER != pin.PreviousCA {
				return "", false
			}
			return record, true
		}
	}
	return "", false
}

// If this narrowly typed exception is used, require both original host
// manifests and all three exact observer leaf-and-issuer pairs on each host.
// Extra sources for other roles remain governed by the original rules.
func (p DIRRenewalPlan) validHostHeldObserverSources() bool {
	aliases := map[string]string{}
	sources := map[string]PostTerminalRoleSource{}
	for _, ref := range p.PostTerminalRoleSources {
		typed := ref.Reference == HostHeldObserverReference
		if !typed {
			if IsHostHeldObserverAlias(ref.SnapshotAlias) || ref.SourceBootID != "" || ref.SourceHostIdentitySHA256 != "" {
				return false
			}
			continue
		}
		if _, ok := p.HostHeldObserverRecord(ref); !ok {
			return false
		}
		if prior, exists := aliases[ref.SnapshotAlias]; exists && prior != ref.ConfigSHA256 {
			return false
		}
		aliases[ref.SnapshotAlias] = ref.ConfigSHA256
		key := ref.Role + "\x00" + ref.Kind
		if _, exists := sources[key]; exists {
			return false
		}
		sources[key] = ref
	}
	if len(sources) == 0 {
		return true
	}
	if len(aliases) != 2 || len(p.Original.Spec.BirthScopes) != 2 || len(sources) != 12 {
		return false
	}
	if p.Original.Spec.BirthScopes[0].Scope.Host == p.Original.Spec.BirthScopes[1].Scope.Host ||
		aliases["host-held/"+p.Original.Spec.BirthScopes[0].Scope.PoolID] == aliases["host-held/"+p.Original.Spec.BirthScopes[1].Scope.PoolID] {
		return false
	}
	for _, b := range p.Original.Spec.BirthScopes {
		alias := "host-held/" + b.Scope.PoolID
		if aliases[alias] == "" || len(hostHeldObserverRecords(b.Scope.Host)) != 3 {
			return false
		}
		for role := range hostHeldObserverRecords(b.Scope.Host) {
			l, lok := sources[role+"\x00leaf"]
			i, iok := sources[role+"\x00issuer"]
			if !lok || !iok || l.SnapshotAlias != alias || i.SnapshotAlias != alias ||
				filepath.Dir(l.CertificatePath) != filepath.Dir(i.CertificatePath) {
				return false
			}
		}
	}
	return true
}
