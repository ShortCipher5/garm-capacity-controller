package incusapi

import (
	"context"
	"net/http"
	"strings"
)

// CheckStockQualificationProject reads the *configured* non-default project on
// an already identity-pinned standalone Incus 7.0.2 route. A nil error means
// only that this particular project declared a one-instance ceiling at read
// time. It proves neither exclusivity, an empty host, absence of late writers,
// persistent enforcement, nor capacity ownership. Never use it to grant writes
// or release slots. The host owner must independently establish the durable
// enrollment before pinning, and fence other routes for any actual mutations.
func (c *Client) CheckStockQualificationProject(ctx context.Context) error {
	if c == nil || c.pin == nil || c.pin.observed.Load() == nil || !name(c.project) || strings.EqualFold(c.project, "default") {
		return ErrConfiguration
	}
	id, err := c.PhysicalIdentity(ctx)
	if err != nil {
		return err
	}
	if id.ServerVersion() != "7.0.2" {
		return ErrUnsupported
	}
	resp, err := c.request(ctx, http.MethodGet, "/1.0/projects/"+c.project, nil, nil)
	if err != nil {
		return err
	}
	if resp.kind != "sync" || resp.serverKeyFingerprint != id.ServerKeyFingerprint() {
		return ErrResponse
	}
	obj, err := object(resp.metadata)
	if err != nil {
		return err
	}
	project, err := field[string](obj, "name")
	if err != nil || project != c.project {
		return ErrResponse
	}
	cfg, err := incus702DeclarationStringMap(obj["config"], 128)
	if err != nil {
		return err
	}
	// Same two explicit backstop forms as the installed stock pair witness.
	total, present := cfg["limits.instances"]
	if total == "1" || (!present && cfg["limits.containers"] == "1" && cfg["limits.virtual-machines"] == "0") {
		return ctx.Err()
	}
	return ErrUnsupported
}
