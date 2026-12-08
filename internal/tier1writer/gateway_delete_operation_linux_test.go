//go:build linux

package tier1writer

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func TestGatewayDeleteOperationRequiresWireExactOriginalAndActiveScope(t *testing.T) {
	authority := admission.StockProviderAuthority{
		Controller: "controller", PoolID: "pool-a", ProviderName: "stock",
		ClientFingerprint: strings.Repeat("a", 64),
	}
	act := admission.Tier1ActivationRecord{Spec: admission.Tier1ActivationSpec{
		Scopes: []admission.Tier1ScopePin{{PoolID: authority.PoolID, Authority: authority}},
	}}
	handle := "garm-orig-v1." + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	other := "garm-orig-v1." + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	legacyID := DeterministicOperationID("gw-delete", authority.Controller+"\x00"+authority.PoolID+"\x00"+handle)
	original := GatewayDeleteRequest{
		MutationHeader: MutationHeader{OperationID: legacyID, Generation: 1},
		Handle:         handle, Authority: authority,
	}
	if generated, err := gatewayDeleteOperationID(authority, handle); err != nil || generated != legacyID {
		t.Fatalf("established gateway wire ID changed: %v %q", err, generated)
	}
	if err := validateGatewayDeleteOperation(act, original); err != nil {
		t.Fatalf("original gateway request refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		modify func(*GatewayDeleteRequest)
		want   error
	}{
		{"different ID", func(r *GatewayDeleteRequest) { r.OperationID = strings.Repeat("c", 64) }, admission.ErrTier1OperationConflict},
		{"different namespace", func(r *GatewayDeleteRequest) {
			r.OperationID = DeterministicOperationID("gw-create", authority.Controller+"\x00"+authority.PoolID+"\x00"+handle)
		}, admission.ErrTier1OperationConflict},
		{"different valid handle", func(r *GatewayDeleteRequest) { r.Handle = other }, admission.ErrTier1OperationConflict},
		{"runner name", func(r *GatewayDeleteRequest) { r.Handle = "runner-a" }, stockhandle.ErrInvalid},
		{"padded handle", func(r *GatewayDeleteRequest) { r.Handle += "=" }, stockhandle.ErrInvalid},
		{"same pool different provider", func(r *GatewayDeleteRequest) { r.Authority.ProviderName = "substituted" }, ErrForbidden},
		{"same pool different provider credential", func(r *GatewayDeleteRequest) { r.Authority.ClientFingerprint = strings.Repeat("d", 64) }, ErrForbidden},
		{"different controller", func(r *GatewayDeleteRequest) {
			r.Authority.Controller = "different"
			r.OperationID, _ = gatewayDeleteOperationID(r.Authority, r.Handle)
		}, ErrForbidden},
		{"different pool", func(r *GatewayDeleteRequest) {
			r.Authority.PoolID = "different"
			r.OperationID, _ = gatewayDeleteOperationID(r.Authority, r.Handle)
		}, ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := original
			tc.modify(&r)
			if err := validateGatewayDeleteOperation(act, r); !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
	for _, invalid := range []string{"", "compound\x00scope"} {
		a := authority
		a.PoolID = invalid
		if _, err := gatewayDeleteOperationID(a, handle); err == nil {
			t.Fatalf("ambiguous pool component accepted: %q", invalid)
		}
	}
}
