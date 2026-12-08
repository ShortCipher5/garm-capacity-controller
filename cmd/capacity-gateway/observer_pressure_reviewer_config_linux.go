//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const maxObserverPressureReviewerConfigBytes = 24 << 10

// Only public endpoint metadata belongs here. Any future caller must resolve
// separately supplied, reviewed credentials before constructing transports.
type observerPressureReviewerEndpointConfig struct {
	Address    string `json:"address"`
	ServerName string `json:"serverName"`
	ServerSPKI string `json:"serverSPKI"`
	ClientSPKI string `json:"clientSPKI"`
}

type observerPressureReviewerHostConfig struct {
	Host       string                                 `json:"host"`
	Enrollment observerPressureReviewerEndpointConfig `json:"enrollment"`
	Observer   observerPressureReviewerEndpointConfig `json:"observer"`
}

type observerPressureReviewerConfig struct {
	Version int                                  `json:"version"`
	Hosts   []observerPressureReviewerHostConfig `json:"hosts"`
}

var observerPressureReviewerDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Only omission disables. An explicit document must describe the exact
// expected roster, not silently leave a subset configured. No file, network,
// credential or startup actions are taken. This metadata preflight is not the
// authority for inherited role pins: the binding constructor independently
// enforces the validated source roster's reserved pin union.
func parseObserverPressureReviewerConfig(raw []byte, expectedHosts []string, reservedSPKIs []string) (*observerPressureReviewerConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	bad := gatewayrpc.ErrConfiguration
	if len(raw) > maxObserverPressureReviewerConfigBytes || len(expectedHosts) == 0 ||
		len(expectedHosts) > maxObserverPressureCohorts || len(reservedSPKIs) > maxObserverPressureReserved {
		return nil, bad
	}
	tree := json.NewDecoder(bytes.NewReader(raw))
	if !observerPressureReviewerJSONValue(tree, 0) {
		return nil, bad
	}
	if _, err := tree.Token(); err != io.EOF {
		return nil, bad
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var out observerPressureReviewerConfig
	if err := dec.Decode(&out); err != nil || out.Version != 1 || len(out.Hosts) != len(expectedHosts) {
		return nil, bad
	}

	roster := make(map[string]bool, len(expectedHosts))
	for _, host := range expectedHosts {
		if !observerPressureHostID.MatchString(host) || roster[host] {
			return nil, bad
		}
		roster[host] = true
	}
	addresses := make(map[string]bool)
	pins := make(map[string]bool)
	for _, pin := range reservedSPKIs {
		if !observerPressurePin(pin) {
			return nil, bad
		}
		pins[pin] = true
	}
	for _, row := range out.Hosts {
		if !roster[row.Host] {
			return nil, bad
		}
		delete(roster, row.Host)
		for _, e := range []observerPressureReviewerEndpointConfig{row.Enrollment, row.Observer} {
			addr, err := netip.ParseAddrPort(e.Address)
			ip := addr.Addr()
			if err != nil || addr.String() != e.Address || addr.Port() == 0 || ip.Is4In6() || ip.Zone() != "" ||
				!(ip.IsLoopback() || (ip.Is4() && ip.IsPrivate())) || !observerPressureReviewerName(e.ServerName) ||
				addresses[e.Address] || !observerPressurePin(e.ServerSPKI) || !observerPressurePin(e.ClientSPKI) ||
				pins[e.ServerSPKI] || pins[e.ClientSPKI] || e.ServerSPKI == e.ClientSPKI {
				return nil, bad
			}
			addresses[e.Address] = true
			pins[e.ServerSPKI], pins[e.ClientSPKI] = true, true
		}
	}
	return &out, nil
}

func observerPressureReviewerName(value string) bool {
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.Zone() == "" && !ip.Is4In6() && ip.String() == value
	}
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !observerPressureReviewerDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// encoding/json would otherwise allow later duplicate values to override
// earlier ones, including case-folded struct keys. Bound nesting as well.
func observerPressureReviewerJSONValue(dec *json.Decoder, depth int) bool {
	if depth > 6 {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			field, ok := key.(string)
			field = strings.ToLower(field)
			if err != nil || !ok || seen[field] {
				return false
			}
			seen[field] = true
			if !observerPressureReviewerJSONValue(dec, depth+1) {
				return false
			}
		}
		tok, err = dec.Token()
		return err == nil && tok == json.Delim('}')
	case json.Delim('['):
		for dec.More() {
			if !observerPressureReviewerJSONValue(dec, depth+1) {
				return false
			}
		}
		tok, err = dec.Token()
		return err == nil && tok == json.Delim(']')
	case json.Delim('}'), json.Delim(']'):
		return false
	default:
		return true
	}
}
