package main

import (
	"slices"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestSyntheticContracts(t *testing.T) {
	for _, tc := range []struct {
		mode, review string
		first, retry []string
	}{
		{"complete", "", nil, nil},
		{"partial", "", nil, []string{"completed", "assignment_fenced", "retired"}},
		{"unknown-version", "unsupported_version", nil, []string{"retired"}},
		{"divergent", "identity_conflict", []string{"assigned", "completed", "assignment_fenced", "retired"}, nil},
		{"missing-middle", "", nil, nil},
		{"still-present", "retired_but_present", nil, []string{"retired"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newFixture(tc.mode)
			r, err := assess(t.Context(), tc.mode, f.expected, f)
			if err != nil {
				t.Fatal(err)
			}
			if r.ReleaseAuthorized || r.Charged != 2 || r.BaselineCharged != 2 || r.Inventory.Epoch < 2 || len(r.Attempts) != 2 {
				t.Fatalf("ledger or evidence %+v", r)
			}
			if !slices.Equal(r.Attempts[0].Unverified, tc.first) || !slices.Equal(r.Attempts[1].Unverified, tc.retry) {
				t.Fatalf("attempts %+v", r.Attempts)
			}
			if tc.review == "" {
				if len(r.Review) != 0 || r.Replays != 1 {
					t.Fatalf("unexpected review %+v", r)
				}
			} else if len(r.Review) != 1 || r.Review[0].Reason != tc.review || tc.mode == "unknown-version" && r.Review[0].Version != 9 {
				t.Fatalf("review %+v", r.Review)
			}
			if tc.mode == "missing-middle" {
				if !r.BarrierClosed || !slices.Equal(r.Inventory.Received, []int{1, 3}) || !slices.Equal(r.Inventory.Missing, []int{2}) {
					t.Fatalf("gap %+v", r)
				}
			} else if r.BarrierClosed {
				t.Fatalf("inventory %+v", r.Inventory)
			}
		})
	}
}

type brokenPages struct {
	fixture
	change func([]page)
}

func (b brokenPages) collect(fence admission.Fence) []page {
	pages := b.fixture.collect(fence)
	b.change(pages)
	return pages
}

func TestInvalidPageLeavesBarrierClosed(t *testing.T) {
	for name, change := range map[string]func([]page){
		"stale":     func(p []page) { p[0].Fence.Nonce = "" },
		"duplicate": func(p []page) { p[2].Index = 1 },
		"mixed":     func(p []page) { p[1].Snapshot = "other" },
		"total":     func(p []page) { p[2].Total++ },
		"unbound":   func(p []page) { p[1].Present[0].Request = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			b := brokenPages{newFixture("partial"), change}
			r, err := assess(t.Context(), name, b.expected, b)
			if err != nil || !r.BarrierClosed || r.Charged != 2 || r.Inventory.Hold == "" {
				t.Fatalf("report %+v error %v", r, err)
			}
		})
	}
}

func TestWrongRunCannotCompleteRetry(t *testing.T) {
	f := newFixture("complete")
	ds := f.events()
	for i := range ds {
		if ds[i].Attempt == 2 && ds[i].Stage == "completed" {
			ds[i].Run = "other"
		}
	}
	r := evaluate(f.expected, ds)
	if len(r.Review) != 1 || r.Review[0].Reason != "binding_mismatch" || !slices.Contains(r.Attempts[1].Unverified, "completed") {
		t.Fatalf("evidence %+v", r)
	}
}
