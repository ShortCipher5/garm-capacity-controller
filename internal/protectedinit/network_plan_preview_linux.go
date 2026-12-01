//go:build linux

package protectedinit

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedns"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

const networkPlanPreviewVersion = "protected-runner-static-network/v1"
const networkPlanPreviewLimit = 2048

var networkPlanResourceID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type networkPlanPreviewWire struct {
	Version      string   `json:"version"`
	DomainID     string   `json:"domain_id"`
	PolicyDigest string   `json:"policy_digest"`
	ResourceID   string   `json:"resource_id"`
	EgressDigest string   `json:"egress_digest"`
	Interface    string   `json:"interface"`
	Address      string   `json:"address"`
	Gateway      string   `json:"gateway"`
	Resolvers    []string `json:"resolvers"`
}

// No current caller can build this from the existing bridge. Independent
// authentic enrollment must select and reserve the exact original address,
// bind it to its original resource, and pin the canonical bytes out of band.
type networkPlanPreviewApproval struct {
	digest, domainID, policyDigest, resourceID, egressDigest string
	address, runnerGateway                                   netip.Prefix
	resolvers                                                []string
}

type parsedNetworkPlanPreview struct {
	address       netip.Prefix
	gateway       netip.Addr
	resolverBytes []byte
}

// parseNetworkPlanPreview is intentionally uncalled by Boot. It only parses
// a fixed canonical plan against separately authenticated caller pins.
// It does not authenticate a file or allocate, discover via DHCP,
// or apply any address, route or resolver.
func parseNetworkPlanPreview(raw []byte, approved networkPlanPreviewApproval) (parsedNetworkPlanPreview, error) {
	var none parsedNetworkPlanPreview
	hash := func(s string) bool { return protectedboot.ValidHash(s) && s != strings.Repeat("0", 64) }
	if len(raw) == 0 || len(raw) > networkPlanPreviewLimit || !hash(approved.digest) || protectedboot.Hash(raw) != approved.digest ||
		!hash(approved.domainID) || !hash(approved.policyDigest) || !hash(approved.egressDigest) ||
		!networkPlanResourceID.MatchString(approved.resourceID) || approved.resourceID == "00000000-0000-0000-0000-000000000000" {
		return none, ErrRefused
	}
	var wire networkPlanPreviewWire
	if json.Unmarshal(raw, &wire) != nil {
		return none, ErrRefused
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(canonical, raw) || wire.Version != networkPlanPreviewVersion || wire.Interface != "eth0" ||
		wire.DomainID != approved.domainID || wire.PolicyDigest != approved.policyDigest ||
		wire.ResourceID != approved.resourceID || wire.EgressDigest != approved.egressDigest {
		return none, ErrRefused
	}
	addr, aerr := netip.ParsePrefix(wire.Address)
	gateway, gerr := netip.ParseAddr(wire.Gateway)
	bridge := approved.runnerGateway
	// Existing immutable nativeegress.Policy supplies a private runner /24
	// and its gateway, never the per-guest address. Compare both pinned
	// fields; never default a gateway, address, or prefix.
	if aerr != nil || gerr != nil || addr.String() != wire.Address || gateway.String() != wire.Gateway ||
		addr != approved.address || addr.Bits() != 24 || !addr.Addr().Is4() || !addr.Addr().IsPrivate() ||
		bridge.Bits() != 24 || !bridge.Addr().Is4() || !bridge.Addr().IsPrivate() ||
		gateway != bridge.Addr() || addr.Masked() != bridge.Masked() || addr.Addr() == gateway ||
		addr.Addr().As4()[3] == 0 || addr.Addr().As4()[3] == 255 || gateway.As4()[3] == 0 || gateway.As4()[3] == 255 ||
		!slices.Equal(wire.Resolvers, approved.resolvers) {
		return none, ErrRefused
	}
	resolverBytes, err := nativedns.Content(wire.Resolvers)
	if err != nil {
		return none, ErrRefused
	}
	return parsedNetworkPlanPreview{address: addr, gateway: gateway, resolverBytes: resolverBytes}, nil
}
