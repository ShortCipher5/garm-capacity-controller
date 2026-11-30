package incusapi

import (
	"context"
	"time"
)

// ReobserveOriginalIdentity compares a journaled subject with a fresh observation on
// the SAME already-pinned daemon/project. The caller must load original from its
// trusted create journal; this method never adopts a same-name instance. Only the
// fresh observation is returned, and only after a match. It is not a delete permit,
// a job-completion fence, proof of past ownership, or a finding of absence.
func (c *Client) ReobserveOriginalIdentity(ctx context.Context, original InstanceIdentityObservation) (InstanceIdentityObservation, error) {
	if _, err := c.originalRoute(original); err != nil {
		return InstanceIdentityObservation{}, err
	}
	s := original.Subject
	live, err := c.OriginalEvidenceReader().ObserveInstanceIdentity(ctx, IdentityExpectation{Name: s.Name, ControllerID: s.ControllerID, PoolID: s.PoolID, ReservationKey: s.ReservationKey, CPUMillis: s.CPUMillis, RAMMiB: s.RAMMiB})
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

// originalRoute verifies the pre-enrolled scope before exposing a resource
// name or operation ID to a connection.
func (c *Client) originalRoute(original InstanceIdentityObservation) (PhysicalServerIdentity, error) {
	if c == nil || c.pin == nil || !fingerprint(original.SubjectFingerprint) {
		return PhysicalServerIdentity{}, ErrConfiguration
	}
	p := c.pin.observed.Load()
	s := original.Subject
	// Reject a wrong route before sending even the runner name to that daemon.
	if p == nil || !p.Valid() || p.ServerKeyFingerprint() != s.BackendKeyFingerprint ||
		p.OriginFingerprint() != s.OriginFingerprint || p.ScopeFingerprint() != s.ScopeFingerprint ||
		p.ServerVersion() != s.ServerVersion || p.ServerName() != s.ServerName || c.project != s.Project {
		return PhysicalServerIdentity{}, ErrConfiguration
	}
	return *p, nil
}

// ReadRecordedDeleteOperation fetches the single operator-independent operation
// address the ledger retained. It returns only remote operation facts. In
// particular Identity is ALWAYS zero: no call can manufacture a verified
// instance, a terminal-incarnation binding, or a release permit from a stored
// struct. Incus can report terminal success even if a name was recycled.
// The admission layer must join these facts back to its canonical durable intent.
func (c *Client) ReadRecordedDeleteOperation(ctx context.Context, original InstanceIdentityObservation, id string) (TerminalOperationRecord, error) {
	if !operationID(id) || !name(original.Subject.Name) {
		return TerminalOperationRecord{}, ErrConfiguration
	}
	pinned, err := c.originalRoute(original)
	if err != nil {
		return TerminalOperationRecord{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	current, err := c.PhysicalIdentity(ctx)
	if err != nil {
		return TerminalOperationRecord{}, err
	}
	if current != pinned || !c.qualifiedObserver(current, true) {
		return TerminalOperationRecord{}, ErrUnsupported
	}
	return c.readTerminalOperation(ctx, current, id, RecoveryDelete, original.Subject.Name)
}
