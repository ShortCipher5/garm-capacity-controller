package incusapi

import "context"

// OriginalEvidenceReader is an explicit, read-only opt-in for the named-project
// container identity/create wire contract demonstrated on Incus 7.0.2. It does
// not extend 6.0.4-only inventory/reconciliation, absence, or mutation contracts.
type OriginalEvidenceReader struct{ c *Client }

func (c *Client) OriginalEvidenceReader() OriginalEvidenceReader { return OriginalEvidenceReader{c} }

// SupportsOriginalEvidence is a wire-format check for the original CREATE
// journal, not attestation of the running version, or permission to write.
func SupportsOriginalEvidence(version, project string) bool {
	return name(project) && (version == "6.0.4" || (version == "7.0.2" && project != "default"))
}

func (c *Client) qualifiedObserver(p PhysicalServerIdentity, namedCapture bool) bool {
	if !p.Valid() {
		return false
	}
	if p.ServerVersion() == "6.0.4" {
		return true
	}
	if !namedCapture || !SupportsOriginalEvidence(p.ServerVersion(), c.project) || c.pin == nil {
		return false
	}
	actual := c.pin.observed.Load()
	return actual != nil && *actual == p
}

func (r OriginalEvidenceReader) ObserveInstanceIdentity(ctx context.Context, expected IdentityExpectation) (VerifiedInstanceIdentity, error) {
	if r.c == nil {
		return VerifiedInstanceIdentity{}, ErrConfiguration
	}
	return r.c.observeInstanceIdentity(ctx, expected, true)
}

func (r OriginalEvidenceReader) CaptureTerminalOperation(ctx context.Context, prior VerifiedInstanceIdentity, id string, kind RecoveryOperationKind) (TerminalOperationObservation, error) {
	if r.c == nil || kind != RecoveryCreate {
		return TerminalOperationObservation{}, ErrConfiguration
	}
	return r.c.captureTerminalOperation(ctx, prior, id, kind, true)
}
