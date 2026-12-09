//go:build linux

package protectedinit

import (
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// prepareCapsuleLink gives the sole reviewed eth0 its connected IPv4 route.
// It never adds a gateway or enables DHCP/DNS. The fixed HTTP proxy has an
// IP-literal address and resolves its own remote destinations.
func prepareCapsuleLink(peer netip.Addr) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ErrRefused
	}
	index, ok := guestNetworkIdentity(interfaces)
	if !ok || !peer.Is4() {
		return ErrRefused
	}
	eth, err := net.InterfaceByIndex(index)
	if err != nil || !capsulePeerOnly(eth, netip.Addr{}) {
		return ErrRefused
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("eth0")
	if err != nil {
		return err
	}
	ip := peer.As4()
	if err := req.SetInet4Addr(ip[:]); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFADDR, req); err != nil {
		return err
	}
	if err := req.SetInet4Addr(net.CIDRMask(30, 32)); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, req); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
		return err
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req); err != nil {
		return err
	}
	eth, err = net.InterfaceByIndex(index)
	if err != nil || eth.Name != "eth0" || eth.Flags&net.FlagUp == 0 || !capsulePeerOnly(eth, peer) {
		return ErrRefused
	}
	return nil
}

func capsulePeerOnly(eth *net.Interface, peer netip.Addr) bool {
	addresses, err := eth.Addrs()
	if err != nil {
		return false
	}
	count := 0
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			return false
		}
		if prefix.Addr().Is4() {
			if prefix.Bits() != 30 || prefix.Addr() != peer {
				return false
			}
			count++
		}
	}
	return count == 1 && peer.IsValid() || count == 0 && !peer.IsValid()
}
