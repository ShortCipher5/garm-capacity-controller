package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

func TestPlacementStudyExample(t *testing.T) {
	raw, err := os.ReadFile("testdata/mixed.json")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := run(bytes.NewReader(raw), &b); err != nil {
		t.Fatal(err)
	}
	var report capacitybroker.StudyReport
	if err := json.Unmarshal(b.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	base, promoted, spread, pack := report.Replays[0], report.Replays[1], report.Replays[2], report.Replays[3]
	if len(base.WaitingLarge) != 1 || base.WaitingLarge[0].LaterAdmittedSmall != 4 ||
		len(promoted.WaitingLarge) != 0 || promoted.AdmittedByFamily["link"] != 1 ||
		spread.Steps[2].Selected != "b" || pack.Steps[2].Selected != "a" ||
		len(spread.Steps[2].NextHeavyHosts) != 0 || !slices.Equal(pack.Steps[2].NextHeavyHosts, []string{"b"}) {
		t.Fatal("queue or residual fit diverged")
	}
	if !base.Storage["shared"].Repeated || !base.Racks["(unknown)"].Unknown ||
		base.Storage["shared"].Commitments != base.FinalCharges[3] ||
		report.Sensitivity[0].RawChanges == 0 || report.Sensitivity[0].HysteresisChanges != 0 {
		t.Fatal("domain or tie not detected")
	}
	var fixture capacitybroker.PlacementStudy
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(fixture.Hosts)
	reversed, err := capacitybroker.ComparePlacements(fixture)
	if err != nil || !reflect.DeepEqual(report, reversed) {
		t.Fatal("inventory order affected ranking", err)
	}
	fixture.Jobs[0].Prefer = "b"
	fixture.Hosts[2].PressureBP += 100
	preferred, err := capacitybroker.ComparePlacements(fixture)
	if err != nil {
		t.Fatal(err)
	}
	step := preferred.Replays[2].Steps[0]
	if step.Selected != "b" || step.WithoutPreference != "a" || step.PreferenceCostBP != 40 ||
		!slices.Equal(step.RecoveredTopChoices, []string{"a"}) || !slices.Equal(step.Feasible, []string{"a", "b"}) {
		t.Fatal(step)
	}
}

func TestEnumerateSmallFleets(t *testing.T) {
	type R = capacitybroker.Resources
	j := capacitybroker.StudyJob{ID: "large", Family: "build", Size: R{2, 2, 2, 1}, Allowed: []string{"a", "b"}, Large: true}
	probe := j
	probe.ID = "probe"
	for cpu := int64(1); cpu <= 3; cpu++ {
		for ram := int64(1); ram <= 3; ram++ {
			for disk := int64(1); disk <= 3; disk++ {
				for mask := range 4 {
					a := capacitybroker.Host{Budget: R{cpu, ram, disk, 1}, AcceptNew: mask&1 != 0, HeavyCPU: 2, HeavyMax: 1}
					b := capacitybroker.Host{Budget: R{4, 4, 4, 2}, AcceptNew: true, HeavyCPU: 2, HeavyMax: int64(mask & 2)}
					f := capacitybroker.PlacementStudy{Revision: "enum", Global: R{8, 8, 8, 4}, Pool: R{8, 8, 8, 4},
						Hosts: []capacitybroker.StudyHost{{ID: "a", Host: a}, {ID: "b", Host: b}},
						Held:  []capacitybroker.StudyCharge{{Host: "b", Size: R{2, 2, 2, 1}}}, Jobs: []capacitybroker.StudyJob{j}, Probe: probe}
					var want []string
					if mask&1 != 0 && cpu >= 2 && ram >= 2 && disk >= 2 {
						want = append(want, "a")
					}
					if mask&2 != 0 {
						want = append(want, "b")
					}
					report, err := capacitybroker.ComparePlacements(f)
					if err != nil {
						t.Fatal(err)
					}
					for _, replay := range report.Replays {
						s := replay.Steps[0]
						if !slices.Equal(want, s.Feasible) || len(want) == 0 && s.Selected != "" ||
							len(want) > 0 && !slices.Contains(want, s.Selected) {
							t.Fatal(f, want, s)
						}
					}
				}
			}
		}
	}
	f := capacitybroker.PlacementStudy{Revision: "mixed", Global: R{4, 4, 4, 2}, Pool: R{4, 4, 4, 2},
		Hosts: []capacitybroker.StudyHost{
			{ID: "a", Host: capacitybroker.Host{AcceptNew: true, Budget: R{1, 3, 2, 1}}},
			{ID: "b", Host: capacitybroker.Host{AcceptNew: true, Budget: R{3, 1, 2, 1}}},
		}, Jobs: []capacitybroker.StudyJob{j}, Probe: probe}
	report, err := capacitybroker.ComparePlacements(f)
	if err != nil || !report.Replays[0].Steps[0].Fragmented || report.Replays[0].Steps[0].Selected != "" {
		t.Fatal("aggregate mistaken for compatible host", err)
	}
}
