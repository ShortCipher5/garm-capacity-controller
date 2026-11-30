package incusapi

import "context"

// ReobserveOriginalIdentity compares a journaled subject with a fresh observation on
// the SAME already-pinned daemon/project. The caller must load original from its
// trusted create journal; this method never adopts a same-name instance. Only the
// fresh observation is returned, and only after a match. It is not a delete permit,
// a job-completion fence, proof of past ownership, or a finding of absence.
func (c *Client) ReobserveOriginalIdentity(ctx context.Context, original InstanceIdentityObservation) (InstanceIdentityObservation, error) {
	if c == nil || c.pin == nil || !fingerprint(original.SubjectFingerprint) {
		return InstanceIdentityObservation{}, ErrConfiguration
	}
	p := c.pin.observed.Load()
	s := original.Subject
	// Reject a wrong route before sending even the runner name to that daemon.
	if p == nil || !p.Valid() || p.ServerKeyFingerprint() != s.BackendKeyFingerprint ||
		p.OriginFingerprint() != s.OriginFingerprint || p.ScopeFingerprint() != s.ScopeFingerprint ||
		p.ServerVersion() != s.ServerVersion || p.ServerName() != s.ServerName || c.project != s.Project {
		return InstanceIdentityObservation{}, ErrConfiguration
	}
	live, err := c.ObserveInstanceIdentity(ctx, IdentityExpectation{Name: s.Name, ControllerID: s.ControllerID, PoolID: s.PoolID, ReservationKey: s.ReservationKey, CPUMillis: s.CPUMillis, RAMMiB: s.RAMMiB})
	if err != nil {
		return InstanceIdentityObservation{}, err
	}
	now := live.Observation()
	// Subject fingerprint covers every immutable input (including UUID, generation
	// and creation time); observation time and mutable runtime status can change.
	if now.SubjectFingerprint != original.SubjectFingerprint || now.Subject != s {
		return InstanceIdentityObservation{}, ErrResponse
	}
	return now, nil
}
