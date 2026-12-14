package managedprojection

import (
	"strings"
	"testing"
)

func TestGuardianInstancesScopedAndRedacted(t *testing.T) {
	a := "11111111-1111-4111-8111-111111111111"
	b := "22222222-2222-4222-8222-222222222222"
	id := "33333333-3333-4333-8333-333333333333"
	row := `{"id":"` + id + `","pool_id":"` + a + `","provider_name":"A","provider_id":"SECRET","name":"runner-a","status":"pending_create","runner_status":"pending","agent_id":1,"job":{"token":"SECRET"}}`
	sibling := `{"pool_id":"` + b + `","provider_name":"A","name":"sibling","token":"SECRET"}`
	pin := PoolPin{Pool: a, Provider: "A"}
	got, e := GuardianInstances([]byte("["+row+","+sibling+"]"), pin)
	if e != nil || !strings.Contains(string(got), "runner-a") || !strings.Contains(string(got), `"provider_id":"assigned"`) || strings.Contains(string(got), "SECRET") || strings.Contains(string(got), "sibling") {
		t.Fatalf("wrong projection: %s %v", got, e)
	}
	otherID := "44444444-4444-4444-8444-444444444444"
	other := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(row, id, otherID), "runner-a", "runner-other"), `"agent_id":1`, `"agent_id":2`)
	for _, duplicate := range []string{
		strings.ReplaceAll(other, otherID, id),
		strings.ReplaceAll(other, "runner-other", "runner-a"),
		strings.ReplaceAll(other, `"agent_id":2`, `"agent_id":1`),
	} {
		if _, e := GuardianInstances([]byte("["+row+","+duplicate+"]"), pin); e == nil {
			t.Fatal("accepted ambiguous positive identity", duplicate)
		}
	}
	for _, v := range []string{`"agent_id":0`, `"agent_id":null`, `"agent_id":-1`, `"agent_id":9223372036854775808`} {
		if _, e := GuardianInstances([]byte("["+strings.ReplaceAll(row, `"agent_id":1`, v)+"]"), pin); e == nil {
			t.Fatal("accepted noncanonical agent ID", v)
		}
	}
	// Stock uses omitempty for unassigned agent IDs. Separate unassigned
	// rows are valid observations, but the absent value remains absent.
	unassigned := strings.ReplaceAll(row, `"agent_id":1,`, "")
	unassigned2 := strings.ReplaceAll(other, `"agent_id":2,`, "")
	got, e = GuardianInstances([]byte("["+unassigned+","+unassigned2+"]"), pin)
	if e != nil || strings.Contains(string(got), "agent_id") {
		t.Fatalf("changed unassigned stock encoding: %s %v", got, e)
	}

	for _, raw := range []string{`null`, `[{"provider_name":"A"}]`, "[" + strings.Replace(row, `"provider_name":"A"`, `"provider_name":"B"`, 1) + "]", "[" + strings.Replace(row, `"pending_create"`, `{"token":"SECRET"}`, 1) + "]", "[" + strings.Replace(row, `"name":"runner-a"`, `"name":"runner-a","name":"duplicate"`, 1) + "]"} {
		if _, e := GuardianInstances([]byte(raw), pin); e == nil {
			t.Fatal("accepted", raw)
		}
	}
}
