package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

func TestCommissioningGatewayStartsWithoutProviderRoutesOnly(t *testing.T) {
	c := configuration{CommissioningOnly: true, Admin: stockStageFixtureConfig()}
	c.Admin.Tier2StockStage.ManualHandoff = &garmmanagement.StockRepositoryHandoffPin{}
	if err := validateCommissioningMode(c, false, false); err != nil {
		t.Fatal(err)
	}
	if validateCommissioningMode(c, true, false) == nil || validateCommissioningMode(c, false, true) == nil {
		t.Fatal("commissioning mixed with fleet runtime")
	}
	withPool := c
	withPool.Pools = map[string]gateway.PoolPolicy{"other": {}}
	if validateCommissioningMode(withPool, false, false) == nil {
		t.Fatal("provisionable pool accepted")
	}
	c.Admin.Tier2StockStage = nil
	if validateCommissioningMode(c, false, false) == nil {
		t.Fatal("missing native stock registration")
	}
}
