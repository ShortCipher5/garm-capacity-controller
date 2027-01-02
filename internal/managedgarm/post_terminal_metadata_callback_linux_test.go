//go:build linux

package managedgarm

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestRenewedPrivateCallbackPhysicalReadbackBinding(t *testing.T) {
	h := func(s string) string { return strings.Repeat(s, 64) }
	dir := "/fixture/edge/"
	cfg := postTerminalIngressConfig{PublicCertificate: dir + "public-edge.crt", PrivateCertificate: dir + "private-edge.crt", PrivateCA: dir + "private-edge-ca.crt", PrivateCAFingerprint: h("3")}
	pin := admission.RenewalPin{Role: admission.MetadataCallbackRenewalRole, Previous: h("1"), Installed: h("2"), PreviousCA: h("3"), InstalledCA: h("3"), LeafKey: h("4"), PreviousCAKey: h("5"), InstalledCAKey: h("5")}
	p := admission.DIRRenewalPlan{Pins: []admission.RenewalPin{pin},
		PostTerminalHeldGateway:        &admission.PostTerminalHeldGatewayReview{},
		PostTerminalPublicWebhookChain: &admission.PostTerminalPublicWebhookChain{SourceHost: "physical", SourceCertificatePath: cfg.PublicCertificate, PreviousConfigSHA256: h("6"), InstalledConfigSHA256: h("7")},
		PostTerminalTrustPins:          []admission.PostTerminalTrustPin{{PublicCertificate: cfg.PublicCertificate, PreviousConfigSHA256: h("6"), InstalledConfigSHA256: h("7")}},
		PostTerminalRoleSources: []admission.PostTerminalRoleSource{
			{Role: pin.Role, Kind: "leaf", Source: "physical", SnapshotAlias: "external-trust/upstream-stock-ingress", ConfigField: "/PrivateCertificate", CertificatePath: cfg.PrivateCertificate, ConfigSHA256: h("6"), PreviousDER: pin.Previous},
			{Role: pin.Role, Kind: "issuer", Source: "physical", SnapshotAlias: "external-trust/upstream-stock-ingress", ConfigField: "/PrivateCA", CertificatePath: cfg.PrivateCA, ConfigSHA256: h("6"), PreviousDER: pin.PreviousCA},
		}}
	expected, e := metadataCallbackExpected(p, cfg)
	if e != nil || expected == nil {
		t.Fatal("valid changed callback proof refused", e)
	}
	raw, _ := json.Marshal(cfg)
	if !validPhysicalMetadataCallback(expected, p, raw) || validPhysicalMetadataCallback(nil, p, raw) {
		t.Fatal("changed callback readback absent or rejected")
	}
	for name, alter := range map[string]func(*metadataCallbackObservation){
		"old leaf":     func(x *metadataCallbackObservation) { x.LeafDER_SHA256 = pin.Previous },
		"wrong issuer": func(x *metadataCallbackObservation) { x.IssuerDER_SHA256 = h("8") },
		"wrong key":    func(x *metadataCallbackObservation) { x.LeafSPKI_SHA256 = h("8") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := *expected
			alter(&bad)
			if validPhysicalMetadataCallback(&bad, p, raw) {
				t.Fatal("invalid callback proof accepted")
			}
		})
	}
	badCfg := cfg
	badCfg.PrivateCertificate = "/fixture/other.crt"
	badRaw, _ := json.Marshal(badCfg)
	if validPhysicalMetadataCallback(expected, p, badRaw) {
		t.Fatal("unreviewed configured leaf path accepted")
	}
	p.Pins[0].Installed = pin.Previous
	if !validPhysicalMetadataCallback(nil, p, raw) || validPhysicalMetadataCallback(expected, p, raw) {
		t.Fatal("unchanged legacy proof semantics changed")
	}
}
