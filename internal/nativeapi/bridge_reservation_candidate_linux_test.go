//go:build linux

package nativeapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
)

type bridgeReservationCandidateApproval struct {
	BaseDigest, Bridge, Gateway, Reserved, Ranges string
}

type bridgeReservationCandidateBytes struct {
	Request                              ResourceRequest
	ProjectedPlanDigest, CandidateDigest string
}

type bridgeReservationRequestBody struct {
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Config map[string]string `json:"config"`
}

func bridgeProjectionDigest(base ResourcePlan, requests []ResourceRequest) string {
	raw, _ := json.Marshal(struct {
		Version, Domain, Policy, Parent string
		Requests                        []ResourceRequest
	}{"fresh-resource-plan/v1", base.domain, base.policy, base.parent, requests})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Test-only projection. It does not return an executable ResourcePlan and
// does not prove that a bridge or original guest exists. The approval must
// originate separately from any planned or read-back network bytes.
func projectBridgeReservationCandidate(base ResourcePlan, network nativeegress.Policy, approved bridgeReservationCandidateApproval) (bridgeReservationCandidateBytes, bool) {
	var none bridgeReservationCandidateBytes
	if !base.uplink || !hash(base.Digest()) || approved.BaseDigest != base.Digest() ||
		bridgeProjectionDigest(base, base.requests) != base.Digest() || network.RunnerGateway() != approved.Gateway ||
		!name(approved.Bridge) || len(approved.Bridge) > 15 || approved.Bridge == "lo" || approved.Bridge == "none" || approved.Bridge == "garm0" ||
		!validBridgeCandidateRanges(approved) {
		return none, false
	}
	requests := base.Requests()
	hit := -1
	for i, r := range requests {
		if r.Path != "/1.0/networks" {
			continue
		}
		if hit >= 0 || r.Method != "POST" {
			return none, false
		}
		var b bridgeReservationRequestBody
		if json.Unmarshal([]byte(r.Body), &b) != nil || b.Name != approved.Bridge || b.Type != "bridge" ||
			b.Config["ipv4.address"] != approved.Gateway || b.Config["ipv4.dhcp"] != "true" ||
			b.Config["ipv4.nat.address"] != network.GuestAddress() || b.Config["dns.nameservers"] != strings.Join(network.DNS(), ",") {
			return none, false
		}
		if _, exists := b.Config["ipv4.dhcp.ranges"]; exists {
			return none, false
		}
		raw, _ := json.Marshal(b)
		if string(raw) != r.Body {
			return none, false
		}
		b.Config["ipv4.dhcp.ranges"] = approved.Ranges
		raw, _ = json.Marshal(b)
		requests[i].Body = string(raw)
		hit = i
	}
	if hit < 0 {
		return none, false
	}
	projected := bridgeProjectionDigest(base, requests)
	raw, _ := json.Marshal(struct {
		Version, ProjectedPlan, Egress string
		Approval                       bridgeReservationCandidateApproval
	}{"garm-private-bridge-candidate/v1", projected, network.Digest(), approved})
	sum := sha256.Sum256(raw)
	return bridgeReservationCandidateBytes{requests[hit], projected, hex.EncodeToString(sum[:])}, true
}

func validBridgeCandidateRanges(a bridgeReservationCandidateApproval) bool {
	g, e1 := netip.ParsePrefix(a.Gateway)
	ip, e2 := netip.ParseAddr(a.Reserved)
	if e1 != nil || e2 != nil || g.String() != a.Gateway || ip.String() != a.Reserved || g.Bits() != 24 || !g.Addr().Is4() || !g.Addr().IsPrivate() ||
		ip == g.Addr() || len(a.Ranges) == 0 || len(a.Ranges) > 4096 {
		return false
	}
	host := func(x netip.Addr) bool { return x.Is4() && g.Contains(x) && x.As4()[3] != 0 && x.As4()[3] != 255 }
	if !host(ip) || !host(g.Addr()) {
		return false
	}
	var prev netip.Addr
	for _, r := range strings.Split(a.Ranges, ",") {
		x, y, ok := strings.Cut(r, "-")
		lo, e1 := netip.ParseAddr(x)
		hi, e2 := netip.ParseAddr(y)
		if !ok || e1 != nil || e2 != nil || lo.String() != x || hi.String() != y || !host(lo) || !host(hi) || hi.Less(lo) ||
			(prev.IsValid() && !prev.Next().Less(lo)) {
			return false
		}
		for _, x := range []netip.Addr{ip, g.Addr()} {
			if !x.Less(lo) && !hi.Less(x) {
				return false
			}
		}
		prev = hi
	}
	return true
}

func TestBridgeReservationCandidateBytesAndVacantReadback(t *testing.T) {
	p, n := egressFixture(t)
	base, err := p.planFreshResources("tank/owned", &n)
	if err != nil {
		t.Fatal(err)
	}
	approval := bridgeReservationCandidateApproval{base.Digest(), p.spec.Pools["pool"].Bridge, n.RunnerGateway(), "10.252.0.10", "10.252.0.2-10.252.0.9,10.252.0.11-10.252.0.254"}
	candidate, ok := projectBridgeReservationCandidate(base, n, approval)
	if !ok || candidate.ProjectedPlanDigest == base.Digest() {
		t.Fatal("projection did not bind changed request")
	}
	repeat, ok := projectBridgeReservationCandidate(base, n, approval)
	if !ok || repeat != candidate || strings.Contains(base.requests[len(base.requests)-1].Body, "ipv4.dhcp.ranges") {
		t.Fatal("nondeterministic or altered baseline")
	}
	var b bridgeReservationRequestBody
	if json.Unmarshal([]byte(candidate.Request.Body), &b) != nil || b.Config["ipv4.dhcp.ranges"] != approval.Ranges {
		t.Fatal("missing exclusions")
	}
	snapshot := map[string]any{"name": b.Name, "status": "Created", "used_by": []string{}, "config": b.Config, "type": "bridge", "managed": true}
	read := func() []byte {
		r, _ := json.Marshal(map[string]any{"type": "sync", "status_code": 200, "metadata": snapshot})
		return r
	}
	if !resourceMatches(read(), candidate.Request) || resourceMatches(read(), base.requests[len(base.requests)-1]) {
		t.Fatal("current matcher failed to distinguish requests")
	}
	a := approval
	a.Reserved = "10.252.0.250"
	a.Ranges = "10.252.0.2-10.252.0.249"
	changed, ok := projectBridgeReservationCandidate(base, n, a)
	if !ok || changed.ProjectedPlanDigest == candidate.ProjectedPlanDigest || changed.CandidateDigest == candidate.CandidateDigest {
		t.Fatal("range change did not change identity")
	}
	b.Config["ipv4.dhcp.ranges"] = a.Ranges
	if resourceMatches(read(), candidate.Request) || !resourceMatches(read(), changed.Request) {
		t.Fatal("readback drift accepted")
	}
	alt := approval
	alt.Reserved = "10.252.0.253"
	alt.Ranges = "10.252.0.2-10.252.0.9"
	first := approval
	first.Ranges = alt.Ranges
	onlyAddress, ok := projectBridgeReservationCandidate(base, n, alt)
	compare, ok2 := projectBridgeReservationCandidate(base, n, first)
	if !ok || !ok2 || onlyAddress.ProjectedPlanDigest != compare.ProjectedPlanDigest || onlyAddress.CandidateDigest == compare.CandidateDigest {
		t.Fatal("side seal must pin reservation even where request is identical")
	}
	for _, pair := range [][2]string{{"10.252.0.10", ""}, {"10.252.0.10", "10.252.0.2-10.252.0.254"}, {"10.252.0.10", "10.252.0.1-10.252.0.9"}, {n.GuestAddress(), approval.Ranges}} {
		a := approval
		a.Reserved, a.Ranges = pair[0], pair[1]
		if _, ok := projectBridgeReservationCandidate(base, n, a); ok {
			t.Fatal("unsafe candidate accepted")
		}
	}
}
