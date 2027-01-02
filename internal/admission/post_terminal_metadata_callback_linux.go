//go:build linux

package admission

import "path/filepath"

// MetadataCallbackSuccessor identifies the exact renewed private ingress
// leaf and original issuer referenced by the shared physical recipe. It is
// derived from the signed plan, never an independently supplied endpoint.
type MetadataCallbackSuccessor struct {
	Pin                  RenewalPin
	LeafPath, IssuerPath string
}

// MetadataCallbackSuccessor returns nil for existing unchanged/absent
// callback roles. A changed leaf must bind the actual shared physical
// ingress source with the same dedicated issuer and unchanged paths.
func (p DIRRenewalPlan) MetadataCallbackSuccessor() (*MetadataCallbackSuccessor, error) {
	var result *MetadataCallbackSuccessor
	found := false
	for _, pin := range p.Pins {
		if pin.Role != MetadataCallbackRenewalRole {
			continue
		}
		if found || pin.PreviousCA != pin.InstalledCA || pin.PreviousCAKey != pin.InstalledCAKey {
			return nil, ErrRenewal
		}
		found = true
		if pin.Previous == pin.Installed {
			continue
		}
		if !nonZeroDigest(pin.Previous) || !nonZeroDigest(pin.Installed) || !nonZeroDigest(pin.PreviousCA) ||
			!nonZeroDigest(pin.LeafKey) || !nonZeroDigest(pin.PreviousCAKey) || pin.LeafKey == pin.PreviousCAKey ||
			p.PostTerminalPublicWebhookChain == nil || p.PostTerminalHeldGateway == nil || len(p.PostTerminalTrustPins) != 1 {
			return nil, ErrRenewal
		}
		public, physical := p.PostTerminalPublicWebhookChain, p.PostTerminalTrustPins[0]
		if physical.PublicCertificate != public.SourceCertificatePath || physical.PreviousConfigSHA256 != public.PreviousConfigSHA256 ||
			physical.InstalledConfigSHA256 != public.InstalledConfigSHA256 || !measuredPublicPath(public.SourceCertificatePath) ||
			filepath.Base(public.SourceCertificatePath) != "public-edge.crt" {
			return nil, ErrRenewal
		}
		dir := filepath.Dir(public.SourceCertificatePath)
		result = &MetadataCallbackSuccessor{Pin: pin}
		for _, ref := range p.PostTerminalRoleSources {
			if ref.Role != MetadataCallbackRenewalRole {
				continue
			}
			if ref.Reference != "" || ref.ConfigBaseDir != "" || ref.PreviousBundleSHA256 != "" ||
				ref.Source != public.SourceHost || ref.SnapshotAlias != "external-trust/upstream-stock-ingress" ||
				ref.ConfigSHA256 != physical.PreviousConfigSHA256 {
				return nil, ErrRenewal
			}
			switch ref.Kind {
			case "leaf":
				if result.LeafPath != "" || ref.ConfigField != "/PrivateCertificate" ||
					ref.CertificatePath != filepath.Join(dir, "private-edge.crt") || ref.PreviousDER != pin.Previous {
					return nil, ErrRenewal
				}
				result.LeafPath = ref.CertificatePath
			case "issuer":
				if result.IssuerPath != "" || ref.ConfigField != "/PrivateCA" ||
					ref.CertificatePath != filepath.Join(dir, "private-edge-ca.crt") || ref.PreviousDER != pin.PreviousCA {
					return nil, ErrRenewal
				}
				result.IssuerPath = ref.CertificatePath
			default:
				return nil, ErrRenewal
			}
		}
		if result.LeafPath == "" || result.IssuerPath == "" {
			return nil, ErrRenewal
		}
	}
	return result, nil
}
