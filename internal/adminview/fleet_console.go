package adminview

import (
	"net/url"
	"strconv"
	"strings"
)

// FleetConsoleCapability identifies the active writer listener independently
// of write permission. Its optional origin is an operator-configured navigation
// hint. Neither service sends credentials or requests to the other origin.
type FleetConsoleCapability struct {
	CommissioningOrigin string `json:"commissioning_origin,omitempty"`
}

func (h *Handler) SetFleetConsole(origin string) error {
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery ||
			strings.ContainsAny(origin, "#%\\") || strings.HasSuffix(u.Host, ":") {
			return ErrConfiguration
		}
		if port := u.Port(); port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return ErrConfiguration
			}
		}
		origin = u.Scheme + "://" + u.Host
	}
	h.fleetConsole = &FleetConsoleCapability{CommissioningOrigin: origin}
	return nil
}
