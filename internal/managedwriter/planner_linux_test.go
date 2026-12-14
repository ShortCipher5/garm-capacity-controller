package managedwriter

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestPlannerReadPair(t *testing.T) {
	primary := [32]byte{9}
	g, e := checkGuardianOptions(guardianOptions([32]byte{1}, [32]byte{2}), primary)
	if e != nil {
		t.Fatal(e)
	}
	key := func(b byte) string { k := [32]byte{b}; return hex.EncodeToString(k[:]) }
	for _, pins := range [][]string{{key(3)}, {key(3), key(3)}, {key(3), key(1)}, {key(9), key(4)}, {key(0), key(4)}, {"bad", key(4)}} {
		if _, e := plannerPins(pins, g, primary); e == nil {
			t.Fatal("invalid role accepted")
		}
	}
	if _, e := plannerPins([]string{key(3), key(4)}, nil, primary); e == nil {
		t.Fatal("missing guardian bindings accepted")
	}
	pools := fmt.Sprintf(`[{"id":%q,"provider_name":"A","repo_id":%q},{"id":%q,"provider_name":"B","repo_id":%q}]`, guardianPoolA, guardianRepoA, guardianPoolB, guardianRepoB)
	jobs := fmt.Sprintf(`[{"repo_id":%q,"workflow_job_id":718,"status":"queued","private":"omitted"},{"repo_id":%q,"workflow_job_id":719,"status":"queued"},{"repo_id":"55555555-5555-4555-8555-555555555555","workflow_job_id":720}]`, guardianRepoA, guardianRepoB)
	instances := fmt.Sprintf(`[{"pool_id":%q,"provider_name":"A","job":{"private":"omitted"}}]`, guardianPoolA)
	for path, raw := range map[string]string{"/api/v1/pools": pools, "/api/v1/jobs": jobs, "/api/v1/instances": instances} {
		out, e := plannerView(path, []byte(raw), g)
		got := string(out)
		if e != nil || strings.Contains(got, "private") || strings.Contains(got, "720") || path == "/api/v1/jobs" && (!strings.Contains(got, "718") || !strings.Contains(got, "719") || strings.Count(got, "queued") != 2) {
			t.Fatalf("%s: %s %v", path, got, e)
		}
	}
	for _, row := range [][2]string{{"/api/v1/pools", strings.Replace(pools, guardianRepoA, guardianRepoB, 1)}, {"/api/v1/pools", "[]"}, {"/api/v1/instances", strings.Replace(instances, guardianPoolA, guardianPoolB, 1)}, {"/api/v1/instances", strings.Replace(instances, guardianPoolA, "unknown", 1)}} {
		if _, e := plannerView(row[0], []byte(row[1]), g); e == nil {
			t.Fatal("accepted inconsistent pair")
		}
	}
}
