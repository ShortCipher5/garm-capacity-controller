//go:build linux

package protectedinit

import (
	"bytes"
	"net/netip"
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedns"
)

// guestNetworkCheckFacts is verifier input only. These values must come from
// the original held guest plus independently enrolled bridge policy in a real
// qualification. Constructing a report never mints OS proof or opens Boot.
type guestNetworkCheckFacts struct {
	name     string
	up       bool
	addrs    []netip.Prefix
	mode     os.FileMode
	uid      uint32
	resolver []byte
}

func qualifiesGuestNetworkReport(got guestNetworkCheckFacts, assigned netip.Addr, bridge netip.Prefix, resolverPins []string) bool {
	if got.name != "eth0" || !got.up || !assigned.Is4() || !assigned.IsGlobalUnicast() ||
		!bridge.IsValid() || !bridge.Addr().Is4() || !bridge.Contains(assigned) ||
		!got.mode.IsRegular() || got.mode.Perm() != 0444 || got.mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || got.uid != 0 {
		return false
	}
	// A distinct IPv4 address or prefix does not qualify this isolated fixture.
	n := 0
	for _, p := range got.addrs {
		if !p.IsValid() {
			return false
		}
		if p.Addr().Is4() {
			if p.Addr() != assigned || p.Masked() != bridge.Masked() {
				return false
			}
			n++
		}
	}
	if n != 1 {
		return false
	}
	want, err := nativedns.Content(resolverPins)
	return err == nil && bytes.Equal(want, got.resolver)
}

func TestGuestNetworkQualificationRequiresAppliedNetworkNotJustBridge(t *testing.T) {
	pins := []string{"1.1.1.1"} // fixture data only; no resolver/file/network access
	resolver, err := nativedns.Content(pins)
	if err != nil {
		t.Fatal(err)
	}
	report := guestNetworkCheckFacts{
		name: "eth0", up: true, mode: 0444, resolver: resolver,
		addrs: []netip.Prefix{netip.MustParsePrefix("10.252.0.5/24")},
	}
	assigned := netip.MustParseAddr("10.252.0.5")
	bridge := netip.MustParsePrefix("10.252.0.0/24")
	if !qualifiesGuestNetworkReport(report, assigned, bridge, pins) {
		t.Fatal("matching offline report refused")
	}
	for _, tc := range []struct {
		name   string
		change func(*guestNetworkCheckFacts)
	}{
		{"link not up", func(r *guestNetworkCheckFacts) { r.up = false }},
		{"no received address", func(r *guestNetworkCheckFacts) { r.addrs = nil }},
		{"link local only", func(r *guestNetworkCheckFacts) { r.addrs = []netip.Prefix{netip.MustParsePrefix("169.254.8.9/16")} }},
		{"wrong lease", func(r *guestNetworkCheckFacts) { r.addrs = []netip.Prefix{netip.MustParsePrefix("10.252.0.6/24")} }},
		{"wrong mask", func(r *guestNetworkCheckFacts) { r.addrs = []netip.Prefix{netip.MustParsePrefix("10.252.0.5/16")} }},
		{"wrong resolver", func(r *guestNetworkCheckFacts) { r.resolver = []byte("nameserver 127.0.0.53\n") }},
		{"resolver symlink", func(r *guestNetworkCheckFacts) { r.mode |= os.ModeSymlink }},
		{"resolver writeable", func(r *guestNetworkCheckFacts) { r.mode = 0664 }},
		{"resolver untrusted owner", func(r *guestNetworkCheckFacts) { r.uid = 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := report
			tc.change(&x)
			if qualifiesGuestNetworkReport(x, assigned, bridge, pins) {
				t.Fatal("incomplete or substituted guest settings accepted")
			}
		})
	}
}
