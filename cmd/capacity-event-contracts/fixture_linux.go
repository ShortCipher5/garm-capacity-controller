package main

import (
	"fmt"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

type fixture struct {
	mode     string
	expected []binding
}

func newFixture(mode string) fixture {
	return fixture{mode, []binding{
		{job{"repo", "run", "build", 1}, "first", "registration-a", "resource-a"},
		{job{"repo", "run", "build", 2}, "retry", "registration-b", "resource-b"},
	}}
}

func (f fixture) events() []delivery {
	var events []delivery
	for i, b := range f.expected {
		for j, stage := range []string{"created", "registered", "assigned", "completed", "assignment_fenced", "retired"} {
			if i == 1 && f.mode == "partial" && j >= 3 {
				break
			}
			tick := 10*i + j + 1
			d := delivery{"fixture", b.Request + "-" + stage, 1, tick, fact{b, stage, tick}}
			if f.mode == "unknown-version" && i == 1 && stage == "retired" {
				d.Version = 9
			}
			events = append(events, d)
		}
	}
	// Deliver the first completion only after the retry assignment. Original
	// occurrence, registration and incarnation remain unchanged.
	late := events[3]
	late.Received = 20
	events = append(events[:3], events[4:]...)
	events = append(events, late)
	replay := events[2]
	replay.Stage, replay.Received = " ASSIGNED ", 21
	if f.mode == "divergent" {
		replay.Registration = f.expected[1].Registration
	}
	return append(events, replay)
}

func (f fixture) collect(fence admission.Fence) []page {
	var pages []page
	for i := 1; i <= 3; i++ {
		p := page{Fence: fence, Snapshot: fmt.Sprintf("sample-%d", fence.Epoch), Index: i, Total: 3}
		if i == 2 && (f.mode == "partial" || f.mode == "still-present" || f.mode == "missing-middle") {
			p.Present = []binding{f.expected[1]}
		}
		if i == 2 && f.mode == "missing-middle" {
			continue
		}
		pages = append(pages, p)
	}
	return pages
}
