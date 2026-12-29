package adminview

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func (h *Handler) UpgradeGate(ctx context.Context, gen uint64) admission.UpgradeGate {
	g := admission.UpgradeGate{Generation: gen}
	unavailable := func() admission.UpgradeGate {
		g.Blocks = append(g.Blocks, "fresh writer and readiness readback required")
		return g
	}
	ledger, e := h.store.Readiness(ctx)
	if e != nil || ledger.Generation != gen {
		return unavailable()
	}
	g.Head = ledger.Head
	g.Epoch = ledger.Epoch
	g.Slots = ledger.Config.Global.Runners
	for _, x := range ledger.Outstanding.Rows {
		g.Charged += x.Size.Runners
	}
	if ledger.Outstanding.UnmatchedLanes > 0 || ledger.Hold != "" || len(ledger.Config.Hosts) == 0 {
		g.Blocks = append(g.Blocks, "inventory or ownership unresolved")
	}
	checkHandoffSize(&g, ledger.Config)
	if !ledger.Paused {
		g.Drain = append(g.Drain, "pause new grants and fence idle registrations")
	}
	raw, e := h.readiness(ctx)
	if e != nil {
		return unavailable()
	}
	v := raw.(readinessView)
	g.Build = v.Build
	g.Until = v.Until
	g.Readiness = v.Revision
	for _, x := range v.Checks {
		if x.State == "ready" {
			continue
		}
		switch x.Check {
		case "Runner intake", "Charged originals":
			g.Drain = append(g.Drain, x.Scope+" · "+x.Check)
		case "Boot identity", "Host inventory", "Stock reader", "Recovery point":
			g.Blocks = append(g.Blocks, x.Scope+" · "+x.Check)
		default:
			if strings.HasPrefix(x.Check, "Certificate ") {
				g.Blocks = append(g.Blocks, x.Check)
			}
		}
	}
	now := time.Now().UTC()
	b := h.backups.Status(ctx, now)
	if b.Last == nil || b.Drift == nil || b.Warning != "" || b.Exposed > int64(b.LossGoal) || b.Last.Manifest.Ledger.Generation != gen || b.Last.Manifest.Ledger.Pending != 0 {
		g.Blocks = append(g.Blocks, "consistent verified recovery set required")
	} else {
		g.Backup = b.Last.Digest
		expiry := b.Last.Manifest.Start.Add(time.Duration(b.LossGoal) * time.Second)
		if expiry.Before(g.Until) {
			g.Until = expiry
		}
	}
	if !h.store.ForecastCurrent(ctx, ledger.Head) {
		return unavailable()
	}
	return g
}

func checkHandoffSize(g *admission.UpgradeGate, cfg admission.Config) {
	if len(cfg.Hosts) > admission.MaintenanceHostLimit {
		g.Drain = append(g.Drain, fmt.Sprintf("Physical upgrade review supports up to %d hosts in one verified handoff", admission.MaintenanceHostLimit))
	}
}
