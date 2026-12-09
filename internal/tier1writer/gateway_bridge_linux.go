//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	common "github.com/cloudbase/garm-provider-common/params"
)

// GatewayStockBridge implements gatewayrpc.NativeStockService inside
// cmd/capacity-gateway by forwarding all guarded CREATE/Get/List/Delete calls
// over mTLS 1.3 to the separately operated Tier 1 writer service.
// It opens NO local canonical SQLite ledger and NEVER falls back to an offline
// NewGuardedNativeStock facade.
type GatewayStockBridge struct {
	client      *Client
	controller  string
	authorities map[admission.StockProviderAuthority]bool
}

// NewGatewayStockBridge constructs the stateless gateway-to-writer RPC bridge.
func NewGatewayStockBridge(client *Client, controller string, authorities []admission.StockProviderAuthority) (*GatewayStockBridge, error) {
	if client == nil || controller == "" || len(authorities) == 0 {
		return nil, ErrUnavailable
	}
	allowed := make(map[admission.StockProviderAuthority]bool, len(authorities))
	for _, a := range authorities {
		if a.Controller != controller || a.PoolID == "" || a.ProviderName == "" || !isHexLen(a.ClientFingerprint, 32) {
			return nil, ErrUnavailable
		}
		allowed[a] = true
	}
	return &GatewayStockBridge{client: client, controller: controller, authorities: allowed}, nil
}

func (b *GatewayStockBridge) AuthorizesStockAuthority(authority admission.StockProviderAuthority) bool {
	return b != nil && b.authorities[authority]
}

func (b *GatewayStockBridge) activeGeneration(ctx context.Context) (uint64, error) {
	st, err := b.client.Status(ctx)
	if err != nil || !st.Activated || st.Fenced || st.HandoverPending || st.Generation < 1 {
		return 0, gateway.ErrUnavailable
	}
	return st.Generation, nil
}

func (b *GatewayStockBridge) CreateStockProvider(ctx context.Context, boot common.BootstrapInstance, authority admission.StockProviderAuthority) (common.ProviderInstance, error) {
	if !b.AuthorizesStockAuthority(authority) {
		return common.ProviderInstance{}, gateway.ErrPolicy
	}
	gen, err := b.activeGeneration(ctx)
	if err != nil {
		return common.ProviderInstance{}, gateway.ErrUnavailable
	}
	opID := admission.Tier1GatewayCreateOperationID(authority, boot.Name)
	if opID == "" {
		return common.ProviderInstance{}, gateway.ErrPolicy
	}
	resp, err := b.createStockWithRetry(ctx, opID, gen, boot, authority)
	if errors.Is(err, errGatewayCreateRecoveryRequired) {
		// The pinned writer recognized an exact prior operation. Recover its
		// original handle and verify live Running state before reporting success
		// to stock GARM. Neither read can dispatch another native operation.
		recovered, err := b.client.RecoverStockProviderCreate(ctx, gen, boot, authority)
		if err != nil || recovered.Generation != gen || !recovered.matchesOriginal(authority, boot.Name) {
			return common.ProviderInstance{}, gateway.ErrUnavailable
		}
		inst, err := b.GetStockProvider(ctx, recovered.Handle, authority)
		if err != nil || inst.ProviderID != recovered.Handle || inst.Name != boot.Name || inst.Status != common.InstanceRunning {
			return common.ProviderInstance{}, gateway.ErrUnavailable
		}
		return inst, nil
	}
	if err != nil {
		return common.ProviderInstance{}, gateway.ErrUnavailable
	}
	return resp.Instance, nil
}

// Keep the same stock invocation alive while its writer recovers. Returning
// early lets GARM enter cleanup and can remove the original registration.
func (b *GatewayStockBridge) createStockWithRetry(ctx context.Context, opID string, gen uint64,
	boot common.BootstrapInstance, authority admission.StockProviderAuthority) (GatewayCreateResponse, error) {
	resp, err := b.client.CreateStockProvider(ctx, opID, gen, boot, authority)
	retryable := func(err error) bool {
		return errors.Is(err, errGuardedDirPreAdmissionRetry) || errors.Is(err, errGatewayCreateTransport)
	}
	if !retryable(err) {
		return resp, err
	}
	// Each request still crosses the writer's exact admission and native
	// dispatch barriers. An admitted original switches to readback.
	retryCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for retryable(err) {
		select {
		case <-retryCtx.Done():
			return GatewayCreateResponse{}, retryCtx.Err()
		case <-ticker.C:
			resp, err = b.client.CreateStockProvider(retryCtx, opID, gen, boot, authority)
		}
	}
	return resp, err
}

func (r GatewayRecoverResponse) matchesOriginal(authority admission.StockProviderAuthority, name string) bool {
	if r.Dir != nil {
		return r.Dir.Authority == authority && r.Dir.NativeName == name
	}
	return r.Record.Handle.Authority == authority && r.Record.Handle.NativeName == name
}

func (b *GatewayStockBridge) RecoverStockProviderCreate(ctx context.Context, boot common.BootstrapInstance, authority admission.StockProviderAuthority) (GatewayRecoverResponse, error) {
	if !b.AuthorizesStockAuthority(authority) {
		return GatewayRecoverResponse{}, gateway.ErrPolicy
	}
	gen, err := b.activeGeneration(ctx)
	if err != nil {
		return GatewayRecoverResponse{}, gateway.ErrUnavailable
	}
	resp, err := b.client.RecoverStockProviderCreate(ctx, gen, boot, authority)
	if err != nil {
		return GatewayRecoverResponse{}, gateway.ErrUnavailable
	}
	return resp, nil
}

func (b *GatewayStockBridge) GetStockProvider(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (common.ProviderInstance, error) {
	if !b.AuthorizesStockAuthority(authority) {
		return common.ProviderInstance{}, gateway.ErrPolicy
	}
	if _, err := stockhandle.Parse(rawHandle); err != nil {
		return common.ProviderInstance{}, gateway.ErrPolicy
	}
	inst, err := b.client.GetStockProvider(ctx, rawHandle, authority)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return common.ProviderInstance{}, gateway.ErrNotFound
		}
		return common.ProviderInstance{}, gateway.ErrUnavailable
	}
	return inst, nil
}

func (b *GatewayStockBridge) ListStockProvider(ctx context.Context, authority admission.StockProviderAuthority) ([]common.ProviderInstance, error) {
	if !b.AuthorizesStockAuthority(authority) {
		return nil, gateway.ErrPolicy
	}
	list, err := b.client.ListStockProvider(ctx, authority)
	if err != nil {
		return nil, gateway.ErrUnavailable
	}
	return list, nil
}

func (b *GatewayStockBridge) DeleteStockProviderWithReason(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (gateway.DeletionReceipt, gateway.NativeStockBlockedReason, error) {
	if !b.AuthorizesStockAuthority(authority) {
		return gateway.DeletionReceipt{}, gateway.NativeStockBlockedNameFallback, gateway.ErrPolicy
	}
	opID, err := gatewayDeleteOperationID(authority, rawHandle)
	if err != nil {
		return gateway.DeletionReceipt{}, gateway.NativeStockBlockedNameFallback, gateway.ErrPolicy
	}
	gen, err := b.activeGeneration(ctx)
	if err != nil {
		return gateway.DeletionReceipt{}, gateway.NativeStockBlockedOwnerFence, gateway.ErrUnavailable
	}
	resp, err := b.client.DeleteStockProviderWithReason(ctx, opID, gen, rawHandle, authority)
	if err != nil {
		reason := resp.BlockedReason
		if reason.OperatorAction() == "" {
			if errors.Is(err, ErrFenced) || errors.Is(err, ErrConflict) {
				reason = gateway.NativeStockBlockedOwnerFence
			} else {
				reason = gateway.NativeStockBlockedRetirementOutcome
			}
		}
		return gateway.DeletionReceipt{}, reason, gateway.ErrUnavailable
	}
	return resp.Receipt, resp.BlockedReason, nil
}

func (b *GatewayStockBridge) DeleteStockProvider(ctx context.Context, rawHandle string, authority admission.StockProviderAuthority) (gateway.DeletionReceipt, error) {
	receipt, _, err := b.DeleteStockProviderWithReason(ctx, rawHandle, authority)
	return receipt, err
}
