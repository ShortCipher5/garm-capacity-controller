//go:build linux

package tier1writer

import (
	"encoding/json"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestStatusReportCustodyReadinessWireCompatibility(t *testing.T) {
	var oldServer StatusReport
	if err := json.Unmarshal([]byte(`{"generation":7}`), &oldServer); err != nil || oldServer.Generation != 7 || oldServer.RetirementCustodyReady {
		t.Fatalf("old server status must decode as not custody-ready: %+v %v", oldServer, err)
	}

	for _, ready := range []bool{false, true} {
		in := StatusReport{Tier1ActiveStatusReport: admission.Tier1ActiveStatusReport{Generation: 7}, RetirementCustodyReady: ready}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out StatusReport
		if err := json.Unmarshal(data, &out); err != nil || out.Generation != 7 || out.RetirementCustodyReady != ready {
			t.Fatalf("readiness and canonical status did not round trip: %s (%v)", data, err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if _, included := fields["retirement_custody_ready"]; included != ready {
			t.Fatalf("unexpected custody readiness on wire: %s", data)
		}
	}
}
