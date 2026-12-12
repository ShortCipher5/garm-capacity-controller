package incussetup

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
)

const (
	// Tier2PressureCollector is a host-side binary with an on-demand fixed
	// SSH command, not the controller-side pressure supervisor systemd unit.
	Tier2PressureCollector = "capacity-host-inventory/garm-host-pressure-v1"
	monitorEvidenceAge     = 90 * time.Second // same maximum as Tier 3 pressure review
)

type Tier2MonitorState string
type Tier2MonitorAction string
type Tier2MonitorActivation string

const (
	Tier2MonitorUnknown       Tier2MonitorState      = "unknown"
	Tier2MonitorAbsent        Tier2MonitorState      = "absent"
	Tier2MonitorInactive      Tier2MonitorState      = "installed_inactive"
	Tier2MonitorNotEnrolled   Tier2MonitorState      = "installed_not_enrolled"
	Tier2MonitorHealthUnknown Tier2MonitorState      = "installed_health_unknown"
	Tier2MonitorStale         Tier2MonitorState      = "stale"
	Tier2MonitorMismatch      Tier2MonitorState      = "ownership_mismatch"
	Tier2MonitorReady         Tier2MonitorState      = "ready"
	Tier2MonitorFixedSSH      Tier2MonitorActivation = "fixed_ssh_command"
	Tier2MonitorService       Tier2MonitorActivation = "service"
)

// Tier2MonitorReview is advisory only. It is safe to serialize but must never
// be consumed as install, startup, enrollment or placement authority.
type Tier2MonitorReview struct {
	State      Tier2MonitorState      `json:"state"`
	NextAction Tier2MonitorAction     `json:"next_action"`
	Activation Tier2MonitorActivation `json:"activation,omitempty"`
	Adopted    bool                   `json:"adopted,omitempty"`
	// Lineage records which independently commissioned authority was checked:
	// "prepared_image", "existing_host", or empty for diagnostic-only reads.
	Lineage string `json:"lineage,omitempty"`
}

func tier2MonitorResult(state Tier2MonitorState, activation Tier2MonitorActivation) Tier2MonitorReview {
	action := Tier2MonitorAction("verify_evidence")
	switch state {
	case Tier2MonitorAbsent:
		action = "review_install"
	case Tier2MonitorInactive:
		action = "review_start"
		if activation == Tier2MonitorFixedSSH {
			action = "review_wiring"
		}
	case Tier2MonitorNotEnrolled:
		action = "review_enrollment"
	case Tier2MonitorHealthUnknown, Tier2MonitorStale:
		action = "review_health"
	case Tier2MonitorMismatch:
		action = "review_ownership"
	case Tier2MonitorReady:
		action = "preserve"
	}
	return Tier2MonitorReview{State: state, NextAction: action, Activation: activation}
}

// Tier2MonitorTarget is supplied only by the selected host's authenticated
// inspection owner and server-declared artifact policy, not a name/IP match.
type Tier2MonitorTarget struct {
	HostID, MachineIDSHA256, BootID, Collector, ArtifactSHA256 string
	Activation                                                 Tier2MonitorActivation
	// Full current exact enrollment when available. Neither stable host ID
	// nor boot alone can stand in for current Incus review/connection keys.
	Enrollment enrolledmonitoring.Enrollment
}

// Tier2MonitorInventory is a single read authenticated by the commissioned
// inventory provider against this exact host, machine, boot and collector.
// An empty row is not absence. Complete must positively cover the exact
// collector's all supported install locations/registration, including
// occupied, unreadable or foreign entries. Existing artifacts should be
// reported even if incomplete; an unreadable identity is not a match.
// ActivationKnown/Active is service-process identity for a service and
// fixed-command wiring for an on-demand collector (no resident PID expected).
type Tier2MonitorInventory struct {
	HostID, MachineIDSHA256, BootID, Collector, ArtifactSHA256 string
	Activation                                                 Tier2MonitorActivation
	ObservedAt                                                 time.Time // controller receipt, not target wall clock
	Complete, Installed, ActivationKnown, Active               bool
}

// Tier2MonitorRoster is from the deployment-owned current Tier 3 policy, not
// historical DB enrollment or a dashboard. Absent is a positive current
// negative; an error, expired lease, or missing source is unknown instead.
type Tier2MonitorRoster struct {
	CheckedAt time.Time
	Absent    bool
	OptIn     enrolledmonitoring.OptIn
}

// Read-only authorities. The caller must obtain these from independently
// commissioned server configuration. A UI payload, SSH text without exact
// authority, or an ordinary setup report cannot be passed as evidence.
type Tier2MonitorSources struct {
	Inventory    func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error)
	Roster       func(context.Context, Tier2MonitorTarget) (Tier2MonitorRoster, error)
	LivePressure func(context.Context, enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error)
}

// InspectTier2Monitor never installs, restarts, provisions credentials or
// changes enrollment. Unknown sources, cancellation, timeout, inconsistent
// rows and receipt expiry cannot authorize any path. Use the already reviewed
// Tier 3 pressure gate below; a live process/unit alone is not health.
func InspectTier2Monitor(ctx context.Context, target Tier2MonitorTarget, sources Tier2MonitorSources) Tier2MonitorReview {
	return inspectTier2Monitor(ctx, target, sources, time.Now)
}

func inspectTier2Monitor(ctx context.Context, target Tier2MonitorTarget, sources Tier2MonitorSources, clock func() time.Time) Tier2MonitorReview {
	unknown := tier2MonitorResult(Tier2MonitorUnknown, "")
	if ctx == nil || ctx.Err() != nil || target.HostID == "" || target.Collector == "" || target.BootID == "" ||
		!bridgeCanonicalSHA256(target.MachineIDSHA256) || !bridgeCanonicalSHA256(target.ArtifactSHA256) ||
		(target.Activation != Tier2MonitorFixedSSH && target.Activation != Tier2MonitorService) || sources.Inventory == nil {
		return unknown
	}
	if target.Activation == Tier2MonitorFixedSSH && target.Collector != Tier2PressureCollector {
		return unknown
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	result := func(state Tier2MonitorState) Tier2MonitorReview {
		if ctx.Err() != nil {
			return unknown
		}
		return tier2MonitorResult(state, target.Activation)
	}
	row, err := sources.Inventory(ctx, target)
	now := clock()
	if err != nil || !tier2MonitorFresh(row.ObservedAt, now) {
		return unknown
	}
	if row.HostID == "" || row.MachineIDSHA256 == "" || row.BootID == "" || row.Collector == "" || row.Activation == "" {
		return unknown
	}
	if row.HostID != target.HostID || row.MachineIDSHA256 != target.MachineIDSHA256 ||
		row.BootID != target.BootID || row.Collector != target.Collector || row.Activation != target.Activation {
		return result(Tier2MonitorMismatch)
	}
	if !row.Installed {
		if !row.Complete || row.Active || row.ArtifactSHA256 != "" {
			return unknown
		}
		return result(Tier2MonitorAbsent)
	}
	if row.ArtifactSHA256 == "" || !bridgeCanonicalSHA256(row.ArtifactSHA256) {
		return result(Tier2MonitorHealthUnknown)
	}
	if row.ArtifactSHA256 != target.ArtifactSHA256 {
		return result(Tier2MonitorMismatch)
	}
	if !row.ActivationKnown {
		return result(Tier2MonitorHealthUnknown)
	}
	if !row.Active {
		return result(Tier2MonitorInactive)
	}
	if sources.Roster == nil {
		return result(Tier2MonitorHealthUnknown)
	}
	roster, err := sources.Roster(ctx, target)
	now = clock()
	if !tier2MonitorFresh(row.ObservedAt, now) {
		return unknown
	}
	if err != nil || roster.CheckedAt.IsZero() || roster.CheckedAt.After(now) {
		return result(Tier2MonitorHealthUnknown)
	}
	if !tier2MonitorFresh(roster.CheckedAt, now) {
		return result(Tier2MonitorStale)
	}
	if roster.Absent {
		if roster.OptIn != (enrolledmonitoring.OptIn{}) {
			return result(Tier2MonitorHealthUnknown)
		}
		return result(Tier2MonitorNotEnrolled)
	}
	opt := roster.OptIn
	if !opt.Enabled || target.Enrollment == (enrolledmonitoring.Enrollment{}) || opt.Enrollment.HostID == "" || opt.Observer.BootID == "" {
		return result(Tier2MonitorHealthUnknown)
	}
	if opt.Enrollment != target.Enrollment || opt.Enrollment.HostID != target.HostID || opt.Observer.BootID != target.BootID ||
		opt.Observer.Role != enrolledmonitoring.PressureObserverRole || opt.Observer.Mode != enrolledmonitoring.PressureObserverMode {
		return result(Tier2MonitorMismatch)
	}
	if sources.LivePressure == nil {
		return result(Tier2MonitorHealthUnknown)
	}
	observer, at, err := sources.LivePressure(ctx, opt)
	now = clock()
	if !tier2MonitorFresh(row.ObservedAt, now) {
		return unknown
	}
	if !tier2MonitorFresh(roster.CheckedAt, now) {
		return result(Tier2MonitorStale)
	}
	if err != nil || at.IsZero() || at.After(now) {
		return result(Tier2MonitorHealthUnknown)
	}
	if observer != opt.Observer {
		return result(Tier2MonitorMismatch)
	}
	if !tier2MonitorFresh(at, now) {
		return result(Tier2MonitorStale)
	}
	// A positive current roster has to survive the sample. The live gate
	// also revalidates its independent review generation around sampling.
	after, err := sources.Roster(ctx, target)
	now = clock()
	if !tier2MonitorFresh(row.ObservedAt, now) {
		return unknown
	}
	if err != nil || after.Absent || after.OptIn != opt ||
		after.CheckedAt.Before(roster.CheckedAt) || !tier2MonitorFresh(after.CheckedAt, now) ||
		!tier2MonitorFresh(at, now) {
		return result(Tier2MonitorHealthUnknown)
	}
	return result(Tier2MonitorReady)
}

func tier2MonitorFresh(at, now time.Time) bool {
	return !at.IsZero() && !now.IsZero() && !at.After(now) && now.Before(at.Add(monitorEvidenceAge))
}

// Tier2PressureGateProbe adapts a preauthorized Tier 3 live source without
// minting its role, starting another collector, or interpreting dashboard
// output. A gate revalidates the exact enrollment, observer and generation
// around a bounded fresh sample. No sample content is exposed for onboarding.
func Tier2PressureGateProbe[T any](authority enrolledmonitoring.Authority, sampler enrolledmonitoring.Sampler[T]) func(context.Context, enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
	return func(ctx context.Context, opt enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
		gate, err := enrolledmonitoring.NewPressure(opt, authority, sampler)
		if err != nil {
			return enrolledmonitoring.Observer{}, time.Time{}, err
		}
		sample, err := gate.Read(ctx)
		return sample.Observer, sample.ObservedAt, err
	}
}
