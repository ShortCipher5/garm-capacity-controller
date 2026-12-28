package managedgarm

import (
	"strings"
	"testing"
	"time"
)

func TestStockEgressTypedPolicyTransition(t *testing.T) {
	old := reviewStockConfig(t)
	old.ExpectedGeneration = strings.Repeat("a", 64)
	next := old
	next.ExpectedGeneration = ""
	next.WriterEndpoint = "172.28.1.1:19440"
	next.OwnerAEndpoint = "172.28.1.1:19443"
	next.OwnerBEndpoint = "172.28.1.1:19444"
	next.IngressPeer = "172.28.1.1"
	tr := StockEgressPolicyTransition{Old: StockEgressBinding{Config: old, ExpectedListener: strings.Repeat("c", 64)}, New: next}
	if tr.validate() != nil {
		t.Fatal("exact staged to active transition")
	}
	for _, mutate := range []func(*StockEgressPolicyTransition){func(t *StockEgressPolicyTransition) { t.New.ExpectedGeneration = strings.Repeat("d", 64) }, func(t *StockEgressPolicyTransition) { t.Old.Config.WriterEndpoint = t.New.WriterEndpoint }, func(t *StockEgressPolicyTransition) { t.New.WriterEndpoint = "" }, func(t *StockEgressPolicyTransition) { t.New.NetworkID = strings.Repeat("b", 64) }, func(t *StockEgressPolicyTransition) { t.New.Peer = "172.28.1.3" }, func(t *StockEgressPolicyTransition) { t.New.DestinationIPv4 = "140.82.112.6" }, func(t *StockEgressPolicyTransition) {
		t.New.ExpiresAt = time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	}, func(t *StockEgressPolicyTransition) { t.New.OwnerAEndpoint = "10.11.12.1:9443" }, func(t *StockEgressPolicyTransition) { t.New.OwnerAEndpoint = "172.28.1.1:19444" }, func(t *StockEgressPolicyTransition) { t.New.IngressPeer = "10.11.12.1" }, func(t *StockEgressPolicyTransition) { t.New.Boundary.GarmID = strings.Repeat("d", 64) }} {
		x := tr
		mutate(&x)
		if x.validate() == nil {
			t.Fatal("transition broadened identity or authority")
		}
	}
	oldRules, _ := stockExpectedFirewall(old)
	newRules, _ := stockExpectedFirewall(next)
	if len(oldRules) >= len(newRules) {
		t.Fatal("active role rules not added")
	}
}
