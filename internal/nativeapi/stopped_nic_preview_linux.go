//go:build linux

package nativeapi

import (
	"net"
	"reflect"
	"strings"
)

const stoppedNICPreviewMACKey = "volatile.eth0.hwaddr"

type stoppedNICPreviewObservation struct {
	resource, domain, policy, name, bridge, plan, mac string
}

// originalStoppedNICPreview retains an assignment from the independently
// authenticated original successful CREATE. It is not proof of physical bridge
// attachment, DHCP, writer exclusivity, or permission to start.
type originalStoppedNICPreview struct {
	observed        stoppedNICPreviewObservation
	createOperation string
}

// captureOriginalStoppedNICPreview is currently unwired. originalResource and
// create must come from the existing owner-settled same CREATE, while raw is its
// separate, authenticated stopped instance read. This parser creates no
// authority from arbitrary JSON and may not be used to adopt a later instance.
func captureOriginalStoppedNICPreview(raw []byte, p Prepared, create Operation, originalResource string) (originalStoppedNICPreview, error) {
	none := originalStoppedNICPreview{}
	if !create.Valid() || create.Outcome() != "succeeded" || !uuid(originalResource) {
		return none, ErrNative
	}
	observation, err := readStoppedNICPreview(raw, p)
	if err != nil || observation.resource != originalResource || observation.domain != create.DomainID() ||
		observation.policy != create.PolicyDigest() || observation.name != create.Name() {
		return none, ErrNative
	}
	return originalStoppedNICPreview{observed: observation, createOperation: create.ID()}, nil
}

// verifyFresh compares a new authenticated read with the separately retained
// original assignment. It never creates or repairs that first assignment.
func (o originalStoppedNICPreview) verifyFresh(raw []byte, p Prepared) error {
	if !uuid(o.createOperation) || !uuid(o.observed.resource) || o.observed.plan != p.digest {
		return ErrNative
	}
	current, err := readStoppedNICPreview(raw, p)
	if err != nil || current != o.observed {
		return ErrNative
	}
	return nil
}

func readStoppedNICPreview(raw []byte, p Prepared) (stoppedNICPreviewObservation, error) {
	none := stoppedNICPreviewObservation{}
	if len(raw) > 8<<20 || !hash(p.digest) || !name(p.name) || !name(p.pool.Bridge) ||
		len(p.pool.Bridge) > 15 || p.pool.Bridge == "garm0" || p.pool.Bridge == "lo" || p.pool.Bridge == "none" {
		return none, ErrNative
	}
	// Preserve the exact deployed parser's stopped UUID, prepared config, image,
	// no-profile and both local/expanded device checks without changing it.
	resource, err := parseStopped(raw, p)
	if err != nil {
		return none, ErrNative
	}
	m, err := syncMetadata(raw)
	if err != nil {
		return none, ErrNative
	}
	dev, err := devices(m["expanded_devices"])
	want := map[string]string{
		"type": "nic", "nictype": "bridged", "parent": p.pool.Bridge, "name": "eth0",
		"security.mac_filtering": "true", "security.port_isolation": "true",
	}
	if err != nil || len(dev) != 2 || !reflect.DeepEqual(dev["eth0"], want) || dev["root"]["type"] != "disk" {
		return none, ErrNative
	}
	cfg, err := stringMap(m["config"])
	if err != nil {
		return none, ErrNative
	}
	domain, policy := cfg["user.garm-capacity.domain"], cfg["user.garm-capacity.policy"]
	value := cfg[stoppedNICPreviewMACKey]
	mac, err := net.ParseMAC(value)
	if !hash(domain) || !hash(policy) || err != nil || len(mac) != 6 || mac.String() != value ||
		mac[0]&1 != 0 || value == "00:00:00:00:00:00" {
		return none, ErrNative
	}
	for key := range cfg {
		if key != stoppedNICPreviewMACKey && strings.HasPrefix(key, "volatile.") && strings.HasSuffix(key, ".hwaddr") {
			return none, ErrNative
		}
	}
	return stoppedNICPreviewObservation{resource: resource, domain: domain, policy: policy, name: p.name, bridge: p.pool.Bridge, plan: p.digest, mac: value}, nil
}
