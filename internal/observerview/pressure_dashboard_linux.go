//go:build linux

package observerview

import (
	"context"
	"errors"
	"sort"
)

const maxPressureDashboardHosts = 8

// This describes host configuration, not a probe result or placement decision.
const pressureSourceNotConfigured PressureStage = "source_not_configured"

var ErrPressureDashboardInventory = errors.New("invalid pressure dashboard inventory or host binding")

// HostPressureRow is display-only. It exposes the approved host label, not
// observer credentials, transport configuration, or signed review details.
type HostPressureRow struct {
	Host string `json:"host"`
	PressureDashboardView
}

type pressureDashboardHost struct {
	host   string
	poller PressurePoller
}

// PressureDashboard is a passive, fixed projection of the approved host
// inventory. It retains no samples and owns no worker or transport.
type PressureDashboard struct {
	hosts []pressureDashboardHost
}

// NewPressureDashboard freezes the approved host IDs and matches each
// configured enrolled source to its exact host. A listed host without a source
// is visible as not configured; a nil source in the map is a configuration error.
// The inventory must come from reviewed server configuration, not a request.
func NewPressureDashboard(approvedHosts []string, enrolled map[string]*EnrolledPressureProjection) (*PressureDashboard, error) {
	if len(approvedHosts) > maxPressureDashboardHosts || len(enrolled) > len(approvedHosts) {
		return nil, ErrPressureDashboardInventory
	}
	seen := make(map[string]bool, len(approvedHosts))
	d := &PressureDashboard{hosts: make([]pressureDashboardHost, 0, len(approvedHosts))}
	for _, host := range approvedHosts {
		if !hostID.MatchString(host) || seen[host] {
			return nil, ErrPressureDashboardInventory
		}
		seen[host] = true
		entry := pressureDashboardHost{host: host}
		if source, exists := enrolled[host]; exists {
			poller, err := NewPressurePoller(source)
			if err != nil || poller.pressurePollState == nil || poller.source == nil ||
				source.config.Enrollment.HostID != host || poller.source.config.Enrollment.HostID != host {
				return nil, ErrPressureDashboardInventory
			}
			// Copy only the handle, not its locked owner and sample state.
			// Replacing the caller-visible canonical handle cannot rebind
			// this frozen host row to a different poller's state.
			entry.poller = *poller
		}
		d.hosts = append(d.hosts, entry)
	}
	for host := range enrolled {
		if !seen[host] {
			return nil, ErrPressureDashboardInventory
		}
	}
	sort.Slice(d.hosts, func(i, j int) bool { return d.hosts[i].host < d.hosts[j].host })
	return d, nil
}

// Snapshot returns independent rows in stable host order. Each available row
// is checked against its own current review and expiry by the existing
// poller. This is a display snapshot, not cross-host atomicity or a lease for
// future use. It never runs the poller, rechecks a remote host or extends expiry.
func (d *PressureDashboard) Snapshot(ctx context.Context) []HostPressureRow {
	if d == nil || len(d.hosts) == 0 {
		return nil
	}
	rows := make([]HostPressureRow, len(d.hosts))
	unavailable := PressureDashboardView{Status: "unavailable"}
	for i, entry := range d.hosts {
		v := unavailable
		if entry.poller.pressurePollState == nil {
			v.Stage = pressureSourceNotConfigured
		} else {
			v = entry.poller.View(ctx)
		}
		if v.Status != "current" {
			v.Readings = nil
			v.SampleExpiresAt = nil
			v.SampleRemainingMS = 0
		}
		rows[i] = HostPressureRow{Host: entry.host, PressureDashboardView: v}
	}
	if ctx == nil || ctx.Err() != nil {
		for i := range rows {
			rows[i].PressureDashboardView = unavailable
		}
	}
	return rows
}
