//go:build linux

package main

import "github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"

// Commissioning starts from an explicitly empty v32 ledger or resumes that
// original ledger after enrollment. Its provider listener has no commands.
// Stock registration and discovery retain their own private scoped transports.
func validateCommissioningMode(c configuration, provision, monitoring bool) error {
	if !c.CommissioningOnly {
		return nil
	}
	if c.Admin == nil || !c.Admin.EnableExperimentalManagement || c.Admin.IncusOnboarding == nil || !c.Admin.IncusOnboarding.GuidedEnrollment ||
		(len(c.Admin.NativeRepositoryScopes) == 0 && (c.Admin.Tier2StockStage == nil || c.Admin.Tier2StockStage.ManualHandoff == nil)) ||
		provision || monitoring || len(c.Pools) > 0 || len(c.Hosts) > 0 || len(c.PreparationPools) > 0 || len(c.StockProviderScopes) > 0 || len(c.NativeStock) > 0 ||
		c.EnableGuardedNativeStock || c.EnableStockProvider || c.ActiveTier1Writer != nil || c.EnableActiveTier1Writer || c.NativeClaims != nil ||
		c.AllocatorLoop != nil || c.EnableRemoteRunnerDisk || c.RemoteRunnerDisk != nil || c.Retirement != nil || c.NativeRetirement != nil || c.JobObserver != nil ||
		(c.Admin.GarmManagement != nil && c.Admin.GarmManagement.PolicyCapIntervalSeconds != 0) {
		return gatewayrpc.ErrConfiguration
	}
	return nil
}
