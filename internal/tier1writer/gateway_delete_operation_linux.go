//go:build linux

package tier1writer

import (
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// gatewayDeleteOperationID preserves the bridge's established wire ID for
// an exact original handle. The handle and ID do not authorize operations.
func gatewayDeleteOperationID(authority admission.StockProviderAuthority, rawHandle string) (string, error) {
	for _, component := range []string{authority.Controller, authority.PoolID} {
		if component == "" || len(component) > 512 || strings.ContainsAny(component, "\x00\r\n") {
			return "", stockhandle.ErrInvalid
		}
	}
	handle, err := stockhandle.Parse(rawHandle)
	if err != nil {
		return "", err
	}
	return DeterministicOperationID("gw-delete", authority.Controller+"\x00"+authority.PoolID+"\x00"+handle.String()), nil
}

// validateGatewayDeleteOperation checks exact provider scope independently of
// the wire ID, which does not include the scoped provider fingerprint. Its
// caller has already checked the authenticated role and current generation.
// This check is not a DELETE receipt or a dispatch/retry decision.
func validateGatewayDeleteOperation(act admission.Tier1ActivationRecord, req GatewayDeleteRequest) error {
	if !scopeAuthorized(act, req.Authority) {
		return ErrForbidden
	}
	expected, err := gatewayDeleteOperationID(req.Authority, req.Handle)
	if err != nil {
		return err
	}
	if req.OperationID != expected {
		return admission.ErrTier1OperationConflict
	}
	return nil
}
