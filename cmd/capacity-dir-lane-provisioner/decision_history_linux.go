package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type decisionHistory struct {
	Directory string `json:"directory"`
	Lineage   string `json:"lineage"`
	archive   *observations.Archive
}

func (h *decisionHistory) open() (func() error, error) {
	a, err := observations.Open(h.Directory, h.Lineage, true)
	if err != nil {
		return nil, errConfig
	}
	h.archive = a
	return a.Close, nil
}

// Only the returned plan and its original expiry reach the provisioner.
// Archive failure cannot authorize, reject, retry or extend a placement.
func (h *decisionHistory) attach(source *laneprovision.GarmDemandSource) {
	numeric := source.NumericByGarmRepo
	source.Select = func(view tier1writer.PlanningStateResponse, obs garmapi.DemandObservation, defs map[string]int64, now time.Time) (capacitybroker.JobPlan, time.Time, error) {
		var review brokerinput.LaneReview
		plan, expires, err := brokerinput.SelectReviewedLane(view, obs, defs, now, &review)
		if err == nil {
			events := review.Events(view, obs, defs, numeric, plan, now)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			for len(events) > 0 {
				n := min(len(events), observations.MaxBatch)
				if _, writeErr := h.archive.Import(ctx, events[:n]); writeErr != nil {
					fmt.Fprintln(os.Stderr, "scheduling history incomplete: observation batch unavailable")
					break
				}
				events = events[n:]
			}
		}
		return plan, expires, err
	}
}
