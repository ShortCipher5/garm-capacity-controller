//go:build linux

package protectedinit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

type reservationOriginalCandidate struct {
	Birth, Domain, Policy, Egress, Bridge, Gateway, Address, Ranges string
}

type reservationOriginalInstance struct {
	UUID, MAC, Parent, NIC string
	Stopped                bool
}

type reservationBridgeReadback struct {
	Bridge, Gateway, Ranges string
	DHCP, Managed           bool
	Attachments             []string // decoded instance UUIDs; nil means missing field
}

// This is a synthetic qualification state machine, not a journal implementation.
// Its only authority is independent model inputs. Passing does not prove durable
// transactions, trustworthy Incus observations, freshness of a real birth, or
// absence of an external DHCP server.
type reservationModelRecord struct {
	candidate reservationOriginalCandidate
	planHash  string
	stopped   reservationOriginalInstance
	phase     uint8
}
type reservationModelJournal map[string]reservationModelRecord

var reservationModelName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,14}$`)
var reservationModelUUID = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

func reservationModelHash(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s && s != strings.Repeat("0", 64)
}
func (c reservationOriginalCandidate) seal() string {
	if !reservationModelHash(c.Birth) || !reservationModelHash(c.Domain) || !reservationModelHash(c.Policy) || !reservationModelHash(c.Egress) ||
		!reservationModelName.MatchString(c.Bridge) || c.Bridge == "lo" || c.Bridge == "garm0" || c.Bridge == "none" || len(c.Ranges) == 0 || len(c.Ranges) > 4096 {
		return ""
	}
	gp, gerr := netip.ParsePrefix(c.Gateway)
	ip, ierr := netip.ParseAddr(c.Address)
	if gerr != nil || ierr != nil || gp.String() != c.Gateway || ip.String() != c.Address || !gp.Addr().Is4() || !gp.Addr().IsPrivate() || gp.Bits() != 24 || ip == gp.Addr() {
		return ""
	}
	host := func(a netip.Addr) bool { return a.Is4() && gp.Contains(a) && a.As4()[3] != 0 && a.As4()[3] != 255 }
	if !host(ip) || !host(gp.Addr()) {
		return ""
	}
	var prev netip.Addr
	for _, r := range strings.Split(c.Ranges, ",") {
		x, y, ok := strings.Cut(r, "-")
		lo, e1 := netip.ParseAddr(x)
		hi, e2 := netip.ParseAddr(y)
		if !ok || e1 != nil || e2 != nil || lo.String() != x || hi.String() != y || !host(lo) || !host(hi) || hi.Less(lo) ||
			(prev.IsValid() && !prev.Next().Less(lo)) {
			return ""
		}
		for _, a := range []netip.Addr{ip, gp.Addr()} {
			if !a.Less(lo) && !hi.Less(a) {
				return ""
			}
		}
		prev = hi
	}
	raw, _ := json.Marshal(struct {
		Version   string
		Candidate reservationOriginalCandidate
	}{"garm-reservation-candidate/v1", c})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
func (c reservationOriginalCandidate) matches(r reservationBridgeReadback) bool {
	return r.Managed && r.DHCP && r.Bridge == c.Bridge && r.Gateway == c.Gateway && r.Ranges == c.Ranges && r.Attachments != nil
}

// fresh is a separate model input for durable first-use entitlement. It must
// not be recomputed from an empty/replaced journal or from bridge readback.
func (j reservationModelJournal) create(c reservationOriginalCandidate, approvedSeal, approvedPlan, committedPlan string, fresh bool, r reservationBridgeReadback) bool {
	if _, exists := j[c.Birth]; j == nil || exists || !fresh || !reservationModelHash(approvedPlan) || approvedPlan != committedPlan ||
		!reservationModelHash(approvedSeal) || c.seal() != approvedSeal || !c.matches(r) || len(r.Attachments) != 0 {
		return false
	}
	j[c.Birth] = reservationModelRecord{candidate: c, planHash: committedPlan, phase: 1}
	return true
}
func (j reservationModelJournal) stoppedReadback(birth, candidateSeal, committedPlan string, expected, current reservationOriginalInstance, r reservationBridgeReadback, phase uint8) (reservationModelRecord, bool) {
	s, ok := j[birth]
	mac, err := net.ParseMAC(expected.MAC)
	exact := ok && s.phase == phase && s.candidate.Birth == birth && s.candidate.seal() != "" &&
		s.candidate.seal() == candidateSeal && s.planHash == committedPlan && expected == current && expected.Stopped &&
		reservationModelUUID.MatchString(expected.UUID) && expected.UUID != "00000000-0000-0000-0000-000000000000" &&
		err == nil && len(mac) == 6 && mac.String() == expected.MAC && mac[0]&1 == 0 && expected.MAC != "00:00:00:00:00:00" &&
		expected.Parent == s.candidate.Bridge && expected.NIC == "eth0" && s.candidate.matches(r) &&
		len(r.Attachments) == 1 && r.Attachments[0] == expected.UUID
	return s, exact
}
func (j reservationModelJournal) bind(birth, candidateSeal, committedPlan string, expected, current reservationOriginalInstance, r reservationBridgeReadback) bool {
	s, ok := j.stoppedReadback(birth, candidateSeal, committedPlan, expected, current, r, 1)
	if !ok {
		return false
	}
	s.stopped, s.phase = expected, 2
	j[birth] = s
	return true
}
func (j reservationModelJournal) consume(birth, candidateSeal, committedPlan string, expected, current reservationOriginalInstance, r reservationBridgeReadback) bool {
	s, ok := j.stoppedReadback(birth, candidateSeal, committedPlan, expected, current, r, 2)
	if !ok || s.stopped != expected {
		return false
	}
	s.phase = 3
	j[birth] = s // synthetic only; real pre-START commit must be durable and atomic.
	return true
}

func TestOriginalAddressReservationModel(t *testing.T) {
	c := reservationOriginalCandidate{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64),
		"isolated", "10.60.0.1/24", "10.60.0.9", "10.60.0.2-10.60.0.8,10.60.0.10-10.60.0.254"}
	seal, plan := c.seal(), strings.Repeat("e", 64)
	expected := reservationOriginalInstance{"12345678-1234-1234-1234-123456789abc", "02:00:00:00:00:01", c.Bridge, "eth0", true}
	empty := reservationBridgeReadback{c.Bridge, c.Gateway, c.Ranges, true, true, []string{}}
	used := empty
	used.Attachments = []string{expected.UUID}
	j := reservationModelJournal{}
	if !j.create(c, seal, plan, plan, true, empty) {
		t.Fatal("valid synthetic candidate refused")
	}
	if j.create(c, seal, plan, plan, true, empty) {
		t.Fatal("provision replay accepted")
	}
	if j.consume(c.Birth, seal, plan, expected, expected, used) {
		t.Fatal("START without stopped owner binding")
	}
	if !j.bind(c.Birth, seal, plan, expected, expected, used) || j.bind(c.Birth, seal, plan, expected, expected, used) {
		t.Fatal("incorrect bind transition")
	}
	for name, change := range map[string]func(*reservationOriginalInstance, *reservationBridgeReadback){
		"running": func(i *reservationOriginalInstance, _ *reservationBridgeReadback) { i.Stopped = false },
		"incarnation": func(i *reservationOriginalInstance, _ *reservationBridgeReadback) {
			i.UUID = "22345678-1234-1234-1234-123456789abc"
		},
		"mac":    func(i *reservationOriginalInstance, _ *reservationBridgeReadback) { i.MAC = "02:00:00:00:00:02" },
		"bridge": func(_ *reservationOriginalInstance, r *reservationBridgeReadback) { r.Bridge = "elsewhere" },
		"range":  func(_ *reservationOriginalInstance, r *reservationBridgeReadback) { r.Ranges = "" },
		"multiple guests": func(_ *reservationOriginalInstance, r *reservationBridgeReadback) {
			r.Attachments = []string{expected.UUID, "another"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			i, r := expected, used
			change(&i, &r)
			if j.consume(c.Birth, seal, plan, expected, i, r) {
				t.Fatal("drift admitted")
			}
		})
	}
	replacement := expected
	replacement.MAC = "02:00:00:00:00:03"
	if j.consume(c.Birth, seal, plan, replacement, replacement, used) {
		t.Fatal("self-consistent replacement admitted")
	}
	if !j.consume(c.Birth, seal, plan, expected, expected, used) {
		t.Fatal("valid synthetic consume refused")
	}
	restored := reservationModelJournal{c.Birth: j[c.Birth]} // retained fixture, not I/O or real restart
	if restored.consume(c.Birth, seal, plan, expected, expected, used) {
		t.Fatal("retained consumed state replayed")
	}
	lost := reservationModelJournal{}
	if lost.consume(c.Birth, seal, plan, expected, expected, used) || lost.create(c, seal, plan, plan, false, empty) {
		t.Fatal("empty journal conferred restart authority")
	}
	for name, change := range map[string]func(*reservationOriginalCandidate){
		"transit /30":             func(i *reservationOriginalCandidate) { i.Address = "10.70.0.2" },
		"no DHCP range":           func(i *reservationOriginalCandidate) { i.Ranges = "" },
		"range includes reserved": func(i *reservationOriginalCandidate) { i.Ranges = "10.60.0.2-10.60.0.254" },
		"different valid address": func(i *reservationOriginalCandidate) { i.Address = "10.60.0.250"; i.Ranges = "10.60.0.2-10.60.0.249" },
	} {
		t.Run(name, func(t *testing.T) {
			i := c
			change(&i)
			r := empty
			r.Ranges = i.Ranges
			if (reservationModelJournal{}).create(i, seal, plan, plan, true, r) {
				t.Fatal("unapproved or invalid candidate admitted")
			}
		})
	}
}
