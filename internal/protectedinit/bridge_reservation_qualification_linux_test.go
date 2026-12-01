//go:build linux

package protectedinit

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

var qualifiedBridgeName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)

type bridgeReservationScope struct {
	birthDigest, bridge, createStoppedUUID, nicMAC string
}

type bridgeReservationApproval struct {
	scope             bridgeReservationScope
	gateway, reserved string
}

type bridgeReservationSnapshot struct {
	scope             bridgeReservationScope
	gateway, reserved string // canonical private IPv4 /24 gateway and guest address
	dhcpEnabled       bool
	dhcpRanges        string // explicit Incus inclusive start-end[,start-end]
}

// This compares data only. A future disposable harness must acquire the pin,
// committed plan, and current effective state from their own independent
// authorities. Success is not a lease reservation, an exclusivity proof or
// proof that the host is running the stated network configuration.
func qualifyBridgeReservation(approval bridgeReservationApproval, planned, effective bridgeReservationSnapshot) error {
	pin := approval.scope
	mac, macErr := net.ParseMAC(pin.nicMAC)
	if !protectedboot.ValidHash(pin.birthDigest) || pin.birthDigest == strings.Repeat("0", 64) ||
		!qualifiedBridgeName.MatchString(pin.bridge) ||
		!networkPlanResourceID.MatchString(pin.createStoppedUUID) || pin.createStoppedUUID == "00000000-0000-0000-0000-000000000000" ||
		macErr != nil || len(mac) != 6 || mac.String() != pin.nicMAC || mac[0]&1 != 0 || pin.nicMAC == "00:00:00:00:00:00" ||
		planned.scope != pin || planned.gateway != approval.gateway || planned.reserved != approval.reserved || effective != planned || !planned.dhcpEnabled ||
		len(planned.dhcpRanges) == 0 || len(planned.dhcpRanges) > 4096 {
		return ErrRefused
	}
	gateway, gErr := netip.ParsePrefix(planned.gateway)
	if gErr != nil || gateway.String() != planned.gateway || gateway.Bits() != 24 ||
		!gateway.Addr().Is4() || !gateway.Addr().IsPrivate() {
		return ErrRefused
	}
	usable := func(a netip.Addr) bool {
		return a.Is4() && gateway.Contains(a) && a.As4()[3] != 0 && a.As4()[3] != 255
	}
	reserved, rErr := netip.ParseAddr(planned.reserved)
	if rErr != nil || reserved.String() != planned.reserved || !usable(gateway.Addr()) ||
		!usable(reserved) || reserved == gateway.Addr() {
		return ErrRefused
	}
	within := func(start, value, end netip.Addr) bool {
		return start.Compare(value) <= 0 && value.Compare(end) <= 0
	}
	var previous netip.Addr
	for _, item := range strings.Split(planned.dhcpRanges, ",") {
		first, last, ok := strings.Cut(item, "-")
		start, startErr := netip.ParseAddr(first)
		end, endErr := netip.ParseAddr(last)
		if !ok || startErr != nil || endErr != nil || start.String() != first || end.String() != last ||
			!usable(start) || !usable(end) || start.Compare(end) > 0 ||
			(previous.IsValid() && previous.Next().Compare(start) >= 0) ||
			within(start, gateway.Addr(), end) || within(start, reserved, end) {
			return ErrRefused
		}
		previous = end
	}
	return nil
}

func TestQualifyBridgeReservation(t *testing.T) {
	pin := bridgeReservationScope{strings.Repeat("a", 64), "incus-test0", "12345678-1234-1234-1234-123456789abc", "02:00:00:00:00:01"}
	base := bridgeReservationSnapshot{pin, "10.66.1.1/24", "10.66.1.20", true, "10.66.1.2-10.66.1.19,10.66.1.21-10.66.1.200"}
	approval := bridgeReservationApproval{pin, base.gateway, base.reserved}
	if err := qualifyBridgeReservation(approval, base, base); err != nil {
		t.Fatalf("consistent fixture rejected: %v", err)
	}
	for _, changed := range []bridgeReservationApproval{{pin, base.gateway, "10.66.1.201"}, {pin, "10.66.1.201/24", base.reserved}} {
		if qualifyBridgeReservation(changed, base, base) == nil {
			t.Fatal("plan/readback agreement overrode independent address approval")
		}
	}
	for _, tc := range []struct{ name, ranges string }{
		{"default", ""}, {"all", "10.66.1.2-10.66.1.254"}, {"bridge", "10.66.1.1-10.66.1.19"},
		{"broadcast", "10.66.1.21-10.66.1.255"}, {"network", "10.66.1.0-10.66.1.19"},
		{"overlap", "10.66.1.2-10.66.1.9,10.66.1.9-10.66.1.19"},
		{"adjacent", "10.66.1.2-10.66.1.9,10.66.1.10-10.66.1.19"},
		{"inverted", "10.66.1.19-10.66.1.2"}, {"foreign", "10.66.1.21-10.66.2.42"},
		{"noncanonical", "10.66.1.02-10.66.1.19"}, {"unsorted", "10.66.1.21-10.66.1.30,10.66.1.2-10.66.1.19"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := base
			bad.dhcpRanges = tc.ranges
			if qualifyBridgeReservation(approval, bad, bad) == nil {
				t.Fatal("bad range accepted with matching effective value")
			}
		})
	}
	for label, modify := range map[string]func(*bridgeReservationSnapshot){
		"birth":       func(s *bridgeReservationSnapshot) { s.scope.birthDigest = strings.Repeat("b", 64) },
		"bridge":      func(s *bridgeReservationSnapshot) { s.scope.bridge = "incus-test1" },
		"replacement": func(s *bridgeReservationSnapshot) { s.scope.createStoppedUUID = "22345678-1234-1234-1234-123456789abc" },
		"mac":         func(s *bridgeReservationSnapshot) { s.scope.nicMAC = "02:00:00:00:00:02" },
		"reserved":    func(s *bridgeReservationSnapshot) { s.reserved = "10.66.1.201" },
		"gateway":     func(s *bridgeReservationSnapshot) { s.gateway = "10.66.1.202/24" },
		"dhcp":        func(s *bridgeReservationSnapshot) { s.dhcpEnabled = false },
		"ranges":      func(s *bridgeReservationSnapshot) { s.dhcpRanges = "10.66.1.2-10.66.1.19" },
	} {
		t.Run(label, func(t *testing.T) {
			effective := base
			modify(&effective)
			if qualifyBridgeReservation(approval, base, effective) == nil {
				t.Fatal("drift accepted")
			}
		})
	}
}
