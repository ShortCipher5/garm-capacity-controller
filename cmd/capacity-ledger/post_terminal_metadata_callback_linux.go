//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const metadataCallbackRenewalRole = admission.MetadataCallbackRenewalRole
const physicalIngressAlias = "external-trust/upstream-stock-ingress"

// The historical metadata/callback server identity is retained. Its leaf
// may renew under its exact fixed issuer and unchanged key/scope.
// Its only actual config is the already distinguished physical ingress recipe,
// which also carries the retained public webhook identity and the renewed
// upstream trust anchor. No generic role can reuse this special pair.
func metadataCallbackSources(sources []admission.PostTerminalRoleSource, review *admission.PostTerminalHeldGatewayReview, source, publicPath, digest string) (admission.PostTerminalRoleSource, admission.PostTerminalRoleSource, bool) {
	var leaf, issuer admission.PostTerminalRoleSource
	if source != "physical" || review == nil || review.RoleSourcesSHA256 != admission.PostTerminalRoleSourcesDigest(sources) ||
		digest == "" || !filepath.IsAbs(publicPath) || filepath.Clean(publicPath) != publicPath || filepath.Base(publicPath) != "public-edge.crt" {
		return leaf, issuer, false
	}
	dir := filepath.Dir(publicPath)
	suffix, ok := strings.CutPrefix(dir, "/root/garm-fresh27-edge-runtime-")
	decoded, err := hex.DecodeString(suffix)
	if !ok || err != nil || len(decoded) != 4 || hex.EncodeToString(decoded) != suffix {
		return leaf, issuer, false
	}
	for _, ref := range sources {
		if ref.Role != metadataCallbackRenewalRole {
			continue
		}
		if ref.Source != source || ref.SnapshotAlias != physicalIngressAlias || ref.Reference != "" || ref.ConfigBaseDir != "" ||
			ref.ConfigSHA256 != digest || ref.PreviousBundleSHA256 != "" || ref.SourceBootID != "" || ref.SourceHostIdentitySHA256 != "" {
			return leaf, issuer, false
		}
		switch ref.Kind {
		case "leaf":
			if leaf.Role != "" || ref.ConfigField != "/PrivateCertificate" || ref.CertificatePath != filepath.Join(dir, "private-edge.crt") {
				return leaf, issuer, false
			}
			leaf = ref
		case "issuer":
			if issuer.Role != "" || ref.ConfigField != "/PrivateCA" || ref.CertificatePath != filepath.Join(dir, "private-edge-ca.crt") {
				return leaf, issuer, false
			}
			issuer = ref
		default:
			return leaf, issuer, false
		}
	}
	return leaf, issuer, leaf.Role != "" && issuer.Role != ""
}

func metadataCallbackConfig(previous, installed []byte, publicPath string, leaf, issuer admission.PostTerminalRoleSource, pin admission.RenewalPin) bool {
	if pin.Role != metadataCallbackRenewalRole || pin.Previous == "" || pin.PreviousCA == "" || pin.LeafKey == "" ||
		pin.Installed == "" || pin.PreviousCA != pin.InstalledCA || pin.PreviousCAKey != pin.InstalledCAKey || leaf.PreviousDER != pin.Previous || issuer.PreviousDER != pin.PreviousCA {
		return false
	}
	for _, raw := range [][]byte{previous, installed} {
		doc, err := roleDocument(raw, nil)
		if err != nil || !roleSourceValue(doc, leaf) || !roleSourceValue(doc, issuer) {
			return false
		}
		path, ok := sourceValue(doc, "/PublicCertificate")
		if !ok || path != publicPath {
			return false
		}
	}
	return true
}

func (c renewalConfig) metadataCallbackPair() (roleFiles, bool) {
	if c.PostTerminal == nil || c.Reboot != nil || c.PostTerminalHeldGateway == nil ||
		c.PostTerminalPublicWebhook == nil || len(c.PostTerminalTrustAnchors) != 1 {
		return roleFiles{}, false
	}
	if _, present := c.Files[metadataCallbackRenewalRole]; present {
		return roleFiles{}, false
	}
	pair := c.Files[physicalIngressAlias]
	a := c.PostTerminalTrustAnchors[0]
	return pair, a.Role == "upstream-stock-ingress" && pair.Previous != "" && pair.Installed != "" &&
		pair.Previous == a.PreviousConfig && pair.Installed == a.InstalledConfig && c.Files[admission.PublicWebhookRenewalRole] == pair
}

func (c renewalConfig) hasHeldMetadataCallbackSourcePair() bool {
	pair, ok := c.metadataCallbackPair()
	if !ok {
		return false
	}
	previous, err := securefiles.Read(pair.Previous, 1<<20)
	installed, err2 := securefiles.Read(pair.Installed, 1<<20)
	if err != nil || err2 != nil || bytes.Equal(previous, installed) {
		return false
	}
	public := c.PostTerminalPublicWebhook
	leaf, issuer, ok := metadataCallbackSources(c.PostTerminalRoleSources, &c.PostTerminalHeldGateway.Review, public.SourceHost, public.SourceCertificatePath, bytesDigest(previous))
	if !ok {
		return false
	}
	pin, ok := c.metadataCallbackPin()
	if !ok {
		return false
	}
	return metadataCallbackConfig(previous, installed, public.SourceCertificatePath, leaf, issuer, pin)
}

// Never trust a caller-supplied changed pin in this special alias. Use
// the same native certificate inspector on the actual staged public copies.
func (c renewalConfig) metadataCallbackPin() (admission.RenewalPin, bool) {
	cert, ok := c.certificate(metadataCallbackRenewalRole)
	if !ok {
		return admission.RenewalPin{}, false
	}
	pin, err := admission.InspectMetadataCallbackRenewal(cert, time.Now().UTC())
	return pin, err == nil
}

func (c renewalConfig) checkOmittedMetadataCallbackRole(previous, installed []byte, p admission.DIRRenewalPlan) bool {
	count := 0
	for _, cert := range c.Certificates {
		if cert.Role == metadataCallbackRenewalRole {
			count++
		}
	}
	if count > 1 {
		return false
	}
	if count == 0 || c.Files[metadataCallbackRenewalRole].Installed != "" {
		return true
	}
	if _, ok := c.metadataCallbackPair(); !ok || p.PostTerminal == nil || p.Reboot != nil || p.PostTerminalHeldGateway == nil ||
		!reflect.DeepEqual(c.PostTerminalHeldGateway.Review, *p.PostTerminalHeldGateway) ||
		p.PostTerminalPublicWebhookChain == nil || len(p.PostTerminalTrustPins) != 1 {
		return false
	}
	public, anchor := p.PostTerminalPublicWebhookChain, p.PostTerminalTrustPins[0]
	oldSHA, newSHA := bytesDigest(previous), bytesDigest(installed)
	if anchor.Role != "upstream-stock-ingress" || public.SourceHost != c.PostTerminalPublicWebhook.SourceHost ||
		public.SourceCertificatePath != c.PostTerminalPublicWebhook.SourceCertificatePath || anchor.PublicCertificate != public.SourceCertificatePath ||
		oldSHA == newSHA || oldSHA != anchor.PreviousConfigSHA256 || newSHA != anchor.InstalledConfigSHA256 ||
		oldSHA != public.PreviousConfigSHA256 || newSHA != public.InstalledConfigSHA256 {
		return false
	}
	leaf, issuer, ok := metadataCallbackSources(p.PostTerminalRoleSources, p.PostTerminalHeldGateway, public.SourceHost, public.SourceCertificatePath, oldSHA)
	pin, valid := c.metadataCallbackPin()
	return ok && valid && pin == pinFor(p, metadataCallbackRenewalRole) && metadataCallbackConfig(previous, installed, public.SourceCertificatePath, leaf, issuer, pin)
}
