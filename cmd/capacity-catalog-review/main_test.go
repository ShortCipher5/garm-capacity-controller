package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestExactImport(t *testing.T) {
	for _, x := range []struct {
		raw  string
		cpu  bool
		want int64
	}{
		{"0.125core", true, 125}, {"0.0001core", true, 1}, {"1500m", true, 1500},
		{"1GB", false, 954}, {"1GiB", false, 1024}, {"1.5GiB", false, 1536}, {"1000MB", false, 954},
	} {
		if n, err := normalize(x.raw, x.cpu); err != nil || n != x.want {
			t.Fatal(x, n, err)
		}
	}
	for _, raw := range []string{"1", "1gb", "2core", "1e6MB", "-1GiB", "9999999999999999GiB"} {
		if _, err := normalize(raw, false); err == nil {
			t.Fatal("accepted invalid memory", raw)
		}
	}
}

func TestCatalogRevision(t *testing.T) {
	raw, err := os.ReadFile("testdata/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	r, err := compare(f)
	if err != nil || !r.After.Accepted || !r.Before.Accepted || r.RemainingCallers != 2 ||
		r.After.Usage["blue/unused@v1"].Status != "unused_in_window" ||
		r.After.Usage["blue/general@v1"].Status != "demand_outside_window" {
		t.Fatal(r, err)
	}
	if r.Retained["held"] != (resources{CPU: 1500, RAM: 1024, Disk: 954, Runners: 1}) ||
		!slices.Equal(r.Comparisons[0].Inflated, []string{"held"}) || len(r.Comparisons[0].Admitted) != 2 ||
		r.Comparisons[0].Additional != (resources{CPU: 500, RAM: 1024, Disk: 70}) ||
		!slices.Equal(r.Comparisons[1].Impossible, []string{"rare"}) {
		t.Fatal("repricing lost historical charge", r)
	}
	f.After.Callers = f.After.Callers[1:]
	f.MissingDays = []int{5}
	r, err = compare(f)
	if err != nil || r.RemainingCallers != 1 || r.RemainingCounts["one"] != 0 ||
		r.RemainingCounts["two"] != 1 || !r.RetirementBlocked || r.After.Usage["blue/unused@v1"].Status != "incomplete_evidence" {
		t.Fatal("cross-repository leakage or gaps hidden", r, err)
	}
	f.After.Profiles = f.After.Profiles[1:]
	f.Proposals[1].Profiles = []string{"red/small@v2"}
	f.After.Callers[0].Selector = "fast"
	raw, err = json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if run(bytes.NewReader(raw), &out) == nil {
		t.Fatal("ambiguous selector accepted")
	}
	var rejected report
	if err := json.Unmarshal(out.Bytes(), &rejected); err != nil || rejected.After.Accepted ||
		!slices.Equal(rejected.After.Resolution[0].Candidates, []string{"blue/general@v1", "red/small@v2"}) {
		t.Fatal("did not return both permitted alternatives", err)
	}
	f.Teams["two"] = []string{"blue"}
	r, err = compare(f)
	if err != nil || !slices.Equal(r.After.Resolution[0].Candidates, []string{"blue/general@v1"}) {
		t.Fatal("unauthorized candidate", err)
	}
}
