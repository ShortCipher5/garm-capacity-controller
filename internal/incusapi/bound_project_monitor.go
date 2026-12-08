package incusapi

import "context"

// BoundProjectMonitor exposes only the two observation reads needed by the
// recorded project-usage collector. It uses the same transport as its
// configured client, but it cannot discover or pin an origin itself. The
// gateway pins this transport only after committing its durable host binding.
type BoundProjectMonitor struct {
	client *Client
}

// BoundProjectMonitor returns a monitoring-only view of c. The view can be
// constructed before reconciliation, but performs no requests until c is
// pinned. A deployment TLS SPKI setting alone is not this reconciliation pin.
func (c *Client) BoundProjectMonitor() BoundProjectMonitor {
	return BoundProjectMonitor{client: c}
}

func (m BoundProjectMonitor) pinned() bool {
	return m.client != nil && m.client.pin != nil && m.client.pin.observed.Load() != nil
}

func (m BoundProjectMonitor) SampleUtilization(ctx context.Context) (UtilizationSample, error) {
	if !m.pinned() {
		return UtilizationSample{}, ErrUnsupported
	}
	// SampleUtilization's inventory GET first checks fresh root metadata
	// against the pin. Later requests also use the pinned TLS transport.
	return m.client.SampleUtilization(ctx)
}

func (m BoundProjectMonitor) HostTotals(ctx context.Context) (HostTotals, error) {
	if !m.pinned() {
		return HostTotals{}, ErrUnsupported
	}
	return m.client.HostTotals(ctx)
}
