package adminview

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"strings"
	"testing"
	"time"
)

func TestRestrictionOverlap(t *testing.T) {
	j := workloadRun{start: time.Unix(1000, 0), end: time.Unix(1100, 0)}
	sample := func(t int64) admission.FleetObservation {
		throttled := int64(1)
		return admission.FleetObservation{OS: &hostinventory.OSMetrics{Counters: &hostinventory.CPUCounters{Boot: "a", Runtime: &pressurepolicy.RuntimeReport{Boot: "a", Since: t - 30000, At: t, Applied: 1000, Ceiling: 2000, Throttled: &throttled}}}}
	}
	v := restrictionOverlap(j, []admission.FleetObservation{sample(1010000), sample(1030000), sample(1030000), sample(1101000)})
	if !strings.Contains(v, "1 sampled runner intervals, 1 reduced quota readings, 1 with aggregate throttling") {
		t.Fatal(v)
	}
}
