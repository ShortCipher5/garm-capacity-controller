package incussetup

import (
	"strings"
	"testing"
)

func TestIncusSetupResourceMonitorHintStrictObservationOnly(t *testing.T) {
	hint := ResourceMonitorHint{State: "present_unverified", Collector: Tier2PressureCollector}
	no := false
	r := Report{
		Nonce: strings.Repeat("1", 64), State: "pristine", Outcome: "observed", Version: "6.0.4",
		Eligible: &no, ResourceMonitorHint: &hint,
	}
	if !r.valid("inspect", r.Nonce) || !r.Mutable() {
		t.Fatal("passive hint changed valid ordinary setup inspection")
	}
	r.Outcome = "changed"
	if r.valid("apply", r.Nonce) {
		t.Fatal("a write result could attest passive monitor metadata")
	}
	r.ResourceMonitorHint = nil
	if !r.valid("apply", r.Nonce) {
		t.Fatal("legacy apply refused without optional hint")
	}
	r.Outcome, r.ResourceMonitorHint = "observed", &hint
	for _, invalid := range []ResourceMonitorHint{
		{State: "ready", Collector: Tier2PressureCollector},
		{State: "absent", Collector: Tier2PressureCollector},
		{State: "present_unverified", Collector: "arbitrary"},
	} {
		r.ResourceMonitorHint = &invalid
		if r.valid("inspect", r.Nonce) {
			t.Fatalf("unreviewed monitor authority: %+v", invalid)
		}
	}

	value := `{"state":"present_unverified","collector":"capacity-host-inventory/garm-host-pressure-v1"}`
	field := `"resource_monitor_hint":` + value
	for _, valid := range []string{"{}", "{" + field + "}",
		`{"resource_monitor_hint":{"collector":"capacity-host-inventory/garm-host-pressure-v1","state":"present_unverified"}}`} {
		if !exactBridgeInspectionIdentityKeys([]byte(valid)) {
			t.Fatalf("valid optional observation refused: %s", valid)
		}
	}
	for _, invalid := range []string{
		"{" + field + "," + field + "}",
		`{"RESOURCE_MONITOR_HINT":` + value + `}`,
		`{"resource_monitor_hint":null}`,
		`{"resource_monitor_hint":[]}`,
		`{"resource_monitor_hint":{"state":null,"collector":"capacity-host-inventory/garm-host-pressure-v1"}}`,
		`{"resource_monitor_hint":{"state":"present_unverified","STATE":"ready","collector":"capacity-host-inventory/garm-host-pressure-v1"}}`,
		`{"resource_monitor_hint":{"state":"absent","state":"present_unverified","collector":"capacity-host-inventory/garm-host-pressure-v1"}}`,
		`{"resource_monitor_hint":{"State":"present_unverified","collector":"capacity-host-inventory/garm-host-pressure-v1"}}`,
		`{"resource_monitor_hint":{"state":"present_unverified","collector":"capacity-host-inventory/garm-host-pressure-v1","machine_id":"private"}}`,
	} {
		if exactBridgeInspectionIdentityKeys([]byte(invalid)) {
			t.Fatalf("unsafe passive metadata accepted: %s", invalid)
		}
	}
}
