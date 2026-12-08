//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
)

// CheckReportedPrivateAdminV2 is an evidence-only veto over one authenticated
// local Incus 6.0.4 /1.0 sample. It does not inspect kernel listeners, prove
// absent endpoints or exclusive custody, or authorize any operation. It is
// used only to withhold v2 identity receipts on an unsafe report.
func (c *Client) CheckReportedPrivateAdminV2(ctx context.Context) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.http == nil ||
		(c.domain == nil && c.capsule == nil) {
		return ErrNative
	}
	raw, err := c.read(ctx, "/1.0")
	if err != nil || checkReportedPrivateAdmin(raw, c.capsule != nil) != nil || ctx.Err() != nil {
		return ErrNative
	}
	return nil
}

func checkReportedPrivateAdminV2(raw []byte) error {
	return checkReportedPrivateAdmin(raw, false)
}

func checkReportedPrivateAdmin(raw []byte, mappedCapsule bool) error {
	meta, err := syncMetadata(raw)
	if err != nil {
		return ErrNative
	}
	auth, ae := field[string](meta, "auth")
	method, me := field[string](meta, "auth_user_method")
	user, ue := field[string](meta, "auth_user_name")
	version, ve := field[string](meta, "api_version")
	public, pe := field[bool](meta, "public")
	// Stock Incus 6.0.4 authorizes a local Unix client by socket access. In
	// the capsule its peer UID translation reports the unmapped host owner
	// as the kernel overflow UID. The concrete capsule transport already
	// verified private pathname access, process identity and confinement.
	validUser := user == "root" || user == "uid=0"
	if mappedCapsule {
		validUser = user == "nobody" || user == "uid=65534"
	}
	if ae != nil || me != nil || ue != nil || ve != nil || pe != nil ||
		auth != "trusted" || method != "unix" || !validUser ||
		version != "1.0" || public {
		return ErrNative
	}
	// Require trusted root over the Unix transport because a merely trusted
	// caller can receive a filtered config without the sensitive settings.
	// Strict object parsing rejects absent/null, duplicate keys and trailers.
	config, err := object(meta["config"])
	if err != nil {
		return ErrNative
	}
	for key := range config {
		v, err := field[string](config, key)
		if err != nil {
			return ErrNative
		}
		// A full Incus config contains unrelated and user-defined settings.
		// Default listener keys are legitimately omitted from the dump.
		switch key {
		case "core.https_address", "cluster.https_address", "core.debug_address",
			"core.metrics_address", "core.storage_buckets_address":
			if v != "" {
				return ErrNative
			}
		}
	}
	env, err := object(meta["environment"])
	if err != nil {
		return ErrNative
	}
	pinned, ve := field[string](env, "server_version")
	cluster, ce := field[bool](env, "server_clustered")
	addresses, ae := field[[]json.RawMessage](env, "addresses")
	// Incus's ListenAddresses("") returns a nonnil empty list. An absent,
	// null or nonempty list is not the observed private configuration.
	if ve != nil || ce != nil || ae != nil || pinned != NativeVersion || cluster || len(addresses) != 0 {
		return ErrNative
	}
	return nil
}
