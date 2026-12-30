package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func example(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("example.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSyntheticBuildComparison(t *testing.T) {
	f := example(t)
	r, err := review(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Rows {
		if m.Total != m.Setup+m.Execution+m.Uncovered {
			t.Fatal("phase accounting")
		}
	}
	if r.Rows[2].Uncovered != 60 || r.Rows[3].Uncovered != 70 || r.CacheCounts["unobserved"] != 1 || r.CacheCounts["miss"] != 2 || r.CacheCounts["restored"] != 2 {
		t.Fatal("missing evidence credited")
	}
	c := r.ByRevision[0]
	if r.Unpaired != 3 || len(r.ByRevision) != 3 || c.Pairs != 1 || c.SetupSavedSeconds != 30 || c.ExecutionSavedSeconds != 0 || c.ColdSeconds-c.WarmSeconds != 30 {
		t.Fatalf("mismatched cohorts %+v", r.ByRevision)
	}
	if r.Image[0].FailureOverhead != 25 || r.Image[1].NetSaved != -5 || r.Image[2].NetSaved != 25 {
		t.Fatal("missing failure cost or incorrect amortization")
	}
	if r.PeakShareChangeBP != 2500 || r.Rows[0].Local != 2 || r.Rows[1].Local != 2 || r.Rows[2].Local != 1 || r.Rows[2].StaleHints != 1 || r.Rows[3].Local != 2 || r.Rows[4].Local != 0 {
		t.Fatal("locality bypassed eligibility, rank or freshness")
	}
	slices.Reverse(f.Builds)
	for i := range f.Builds {
		slices.Reverse(f.Builds[i].Candidates)
	}
	if reordered, err := review(f); err != nil || !reflect.DeepEqual(r, reordered) {
		t.Fatal("order changed report")
	}
}

func TestRefuseInvalidBuildEvidence(t *testing.T) {
	for _, mutate := range []func(*fixture){
		func(f *fixture) { f.Builds[0].Phases[0].To++ },
		func(f *fixture) { f.Builds[0].Phases[1].To++ },
		func(f *fixture) { f.Builds[0].Run = 2 },
		func(f *fixture) { f.Image.BaselineRun = 3 },
		func(f *fixture) { f.Builds[1].Cache = "inferred" },
	} {
		f := example(t)
		mutate(&f)
		if _, err := review(f); err == nil {
			t.Fatal("invalid fixture accepted")
		}
	}
	var out bytes.Buffer
	if run(strings.NewReader(`{"Version":1,"Builds":[{"log":"discard"}]}`), &out) == nil || out.Len() != 0 {
		t.Fatal("unexpected free text")
	}
}
