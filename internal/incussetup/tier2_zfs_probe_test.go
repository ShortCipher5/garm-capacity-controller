package incussetup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTier2StorageSSHProbeScopesInventoryWithoutDeviceClaims(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	target := tier2TestTarget(t)
	policy := Tier2StorageProbePolicy{MachineIDSHA256: strings.Repeat("1", 64), ZPoolSHA256: strings.Repeat("2", 64), ZFSSHA256: strings.Repeat("3", 64)}
	report := tier2Report("configured", "zfs")
	for _, tc := range []struct {
		name, want string
		edit       func(*tier2StorageProbeReply)
		withhold   bool
	}{
		{"exact active original", "zfs_existing_exact_root", nil, false},
		{"wrong nonce/request digest", "zfs_inventory_unverified", func(r *tier2StorageProbeReply) { r.RequestSHA256 = strings.Repeat("f", 64) }, true},
		{"positive detector cannot pretend no importables", "zfs_inventory_unverified", func(r *tier2StorageProbeReply) { r.Inventory.Importables = "clear" }, true},
		{"missing authenticated Incus root", "zfs_inventory_unverified", func(r *tier2StorageProbeReply) { r.Inventory.IncusRoot = nil }, true},
		{"storage topology changed", "zfs_foreign_topology", func(r *tier2StorageProbeReply) { r.Inventory.Pools[0].GUID = "119" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := target.reviewTier2StorageWithProbe(context.Background(), "runner-x", tier2Intent(), report, policy, func() time.Time { return now }, func(ctx context.Context, raw []byte) ([]byte, error) {
				var request tier2StorageProbeRequest
				if e := json.Unmarshal(raw, &request); e != nil {
					t.Fatal(e)
				}
				if request.Protocol != tier2StorageProbeProtocol || request.Challenge.ObservationNonce != report.Nonce || request.Challenge.IncusCertificateSHA256 != report.Certificate ||
					request.Challenge.RootDriver != "zfs" || request.Policy != policy || request.IncusVersion != report.Version {
					t.Fatalf("probe lost the authorized target scope: %+v", request)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("probe has no time budget")
				}
				reply := tier2StorageProbeReply{Protocol: tier2StorageProbeProtocol, RequestSHA256: tier2StorageDigest(raw), Inventory: tier2Inventory()}
				if tc.edit != nil {
					tc.edit(&reply)
				}
				return json.Marshal(reply)
			})
			if err != nil || plan.Status != tc.want || plan.InventoryVerified == tc.withhold || plan.AutomaticStorageChange || plan.ZFSScalingQualified {
				t.Fatalf("%+v %v", plan, err)
			}
		})
	}
}
