package incusapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// CreateAcceptance is scoped to the original successful asynchronous CREATE
// response from a client already pinned to a named Incus 7.0.2 deployment.
// It is not a terminal outcome, absence proof, operation recovery mechanism,
// release authority or fence. No constructor accepts a deserialized receipt.
type CreateAcceptance struct {
	physical     PhysicalServerIdentity
	expected     IdentityExpectation
	specDigest   string
	operation    string
}

// StockCreateSpecDigest binds the typed, validated specification, including
// ordered profiles and bootstrap bytes. Do not log the input or embed the
// bootstrap itself in the owner journal. The version domain covers this type's
// current wire mapping; a future mapping change must version the digest.
func StockCreateSpecDigest(spec InstanceSpec) (string, error) {
	if err := ValidateSpec(spec); err != nil {
		return "", err
	}
	if spec.Type != "container" {
		return "", ErrUnsupported
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return "", ErrConfiguration
	}
	h := sha256.New()
	h.Write([]byte("incus-stock-owner-create/v1\x00"))
	h.Write(raw)
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// MatchesDispatch is for an enrolled owner comparing a sealed acceptance to its
// durable claim. Scope and server key must come from independent enrollment;
// digest and reservation must come from the exact committed one-shot intent.
func (a CreateAcceptance) MatchesDispatch(scope, key, reservation, digest string) bool {
	return a.physical.Valid() && operationID(a.operation) && fingerprint(a.specDigest) &&
		a.physical.ScopeFingerprint() == scope && a.physical.ServerKeyFingerprint() == key &&
		a.expected.ReservationKey == reservation && a.specDigest == digest
}

func (a CreateAcceptance) OperationID() string { return a.operation }

// MatchesTerminal compares the sealed original acceptance with an authenticated
// readback. The caller still needs a unique durable claim and exclusive routing;
// matching resource names are not proof of independent writer exclusion.
func (a CreateAcceptance) MatchesTerminal(o TerminalOperationObservation) bool {
	if !a.physical.Valid() || !operationID(a.operation) || !o.Valid() {
		return false
	}
	r := o.Record()
	s := r.Identity.Subject
	return r.Kind == RecoveryCreate && r.OperationID == a.operation && r.ResourceReadbackMatched &&
		s.ScopeFingerprint == a.physical.ScopeFingerprint() && s.OriginFingerprint == a.physical.OriginFingerprint() &&
		s.BackendKeyFingerprint == a.physical.ServerKeyFingerprint() && s.ServerName == a.physical.ServerName() &&
		s.ServerVersion == a.physical.ServerVersion() && s.Name == a.expected.Name && s.ControllerID == a.expected.ControllerID &&
		s.PoolID == a.expected.PoolID && s.ReservationKey == a.expected.ReservationKey &&
		s.CPUMillis == a.expected.CPUMillis && s.RAMMiB == a.expected.RAMMiB
}

func (c *Client) createAcceptance(spec InstanceSpec, response envelope, metadata map[string]json.RawMessage, id string, pin *PhysicalServerIdentity) CreateAcceptance {
	if pin == nil || !pin.Valid() || pin.ServerVersion() != "7.0.2" || strings.EqualFold(c.project, "default") ||
		spec.Type != "container" || response.kind != "async" || response.serverKeyFingerprint != pin.ServerKeyFingerprint() {
		return CreateAcceptance{}
	}
	if response.operation != "/1.0/operations/"+id &&
		response.operation != "/1.0/operations/"+id+"?"+(url.Values{"project": {c.project}}).Encode() {
		return CreateAcceptance{}
	}
	returnedID, err := field[string](metadata, "id")
	if err != nil || returnedID != id || rejectFolded(metadata, "id") != nil {
		return CreateAcceptance{}
	}
	digest, err := StockCreateSpecDigest(spec)
	if err != nil {
		return CreateAcceptance{}
	}
	return CreateAcceptance{physical: *pin, operation: id, specDigest: digest, expected: IdentityExpectation{
		Name: spec.Name, ControllerID: spec.ControllerID, PoolID: spec.PoolID, ReservationKey: spec.ReservationKey,
		CPUMillis: spec.CPUMillis, RAMMiB: spec.RAMMiB,
	}}
}
