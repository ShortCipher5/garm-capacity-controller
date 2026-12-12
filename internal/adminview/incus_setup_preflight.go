package adminview

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

type incusSetupPreflight struct {
	Incus                 incusSetupPreflightStep `json:"incus"`
	ZFS                   incusSetupPreflightStep `json:"zfs"`
	Monitor               incusSetupPreflightStep `json:"monitor"`
	StockDirApplyWithheld bool                    `json:"stock_dir_apply_withheld,omitempty"`
}

type incusSetupPreflightStep struct {
	State             string                                `json:"state"`
	Category          string                                `json:"category,omitempty"`
	ReasonCode        string                                `json:"reason_code"`
	NextAction        string                                `json:"next_action"`
	Limitation        string                                `json:"limitation,omitempty"`
	ConfiguredDriver  string                                `json:"configured_driver,omitempty"`
	RequestedDriver   string                                `json:"requested_driver,omitempty"`
	InventoryVerified bool                                  `json:"inventory_verified,omitempty"`
	ImportedPoolCount int                                   `json:"imported_pool_count,omitempty"`
	Activation        string                                `json:"activation,omitempty"`
	Adopted           bool                                  `json:"adopted,omitempty"`
	Lineage           string                                `json:"lineage,omitempty"`
	ConfiguredZFS     *incussetup.Tier2ConfiguredZFSSource  `json:"configured_zfs,omitempty"`
	PassiveStorage    *incussetup.Tier2StorageProbeEvidence `json:"passive_storage,omitempty"`
	ArtifactHint      *incussetup.ResourceMonitorHint       `json:"artifact_hint,omitempty"`
}

const stockOpenZFSTopologyLimitation = "stock_openzfs_no_safe_noload_topology_source"

func validIncusSetupStoragePreflight(driver string) bool {
	return driver == "" || driver == "dir" || driver == "zfs"
}

func classifyIncusCategory(state string) string {
	switch state {
	case "missing", "pristine":
		return "clean"
	case "configured":
		return "configured"
	case "pristine_missing_dnsmasq":
		return "partial"
	case "unsupported":
		return "foreign_conflicting"
	default:
		return "unknown"
	}
}

func classifyStorageCategory(state string) string {
	switch state {
	case "not_requested":
		return "not_requested"
	case "zfs_no_tools_or_pools", "stock_dir_separate_lane":
		return "clean"
	case "zfs_existing_exact_root", "stock_dir_existing":
		return "configured"
	case "zfs_tools_only", "zfs_tools_only_no_pools", "zfs_existing_pool_not_bound",
		"zfs_existing_unreviewed", "zfs_partial_or_importable", "zfs_partial_or_uncertain":
		return "partial"
	case "zfs_foreign_topology", "zfs_root_binding_conflict", "wrong_driver":
		return "foreign_conflicting"
	default:
		return "unknown"
	}
}

func classifyMonitorCategory(state string) string {
	switch state {
	case "not_requested":
		return "not_requested"
	case "absent":
		return "clean"
	case "ready":
		return "configured"
	case "installed_inactive", "installed_not_enrolled", "stale":
		return "partial"
	case "ownership_mismatch":
		return "foreign_conflicting"
	default:
		return "unknown"
	}
}

// projectIncusSetupPreflight is diagnostic only and does not participate in
// deriving a review digest, route proof, placement guard, or mutation.
func projectIncusSetupPreflight(ctx context.Context, id string, target IncusSetupTarget, r incussetup.Report, passive incussetup.Tier2StorageProbeEvidence) incusSetupPreflight {
	return projectIncusSetupPreflightWithPlan(ctx, id, target, r, passive, nil)
}

func projectIncusSetupPreflightWithPlan(ctx context.Context, id string, target IncusSetupTarget, r incussetup.Report, passive incussetup.Tier2StorageProbeEvidence, verifiedPlan *incussetup.Tier2StoragePlan) incusSetupPreflight {
	incus := incusSetupPreflightStep{State: "observation_unavailable", ReasonCode: "incus_observation_unavailable", NextAction: "verify_evidence"}
	actions := map[string]string{
		"missing": "review_stock_prerequisites", "pristine": "review_initialization",
		"configured": "preserve", "pristine_missing_dnsmasq": "review_bridge_prerequisite",
		"manual_review": "operator_review_no_setup_changes", "unsupported": "review_supported_platform",
	}
	if action := actions[r.State]; action != "" && r.Outcome == "observed" && r.Eligible != nil && !*r.Eligible {
		incus.State, incus.NextAction = r.State, action
		incus.ReasonCode = "bounded_reason_unavailable"
		if incussetup.ValidIncusPreflightReason(r.State, r.IncusPreflightReason) {
			incus.ReasonCode = r.IncusPreflightReason
		}
	}
	zfs := incusSetupPreflightStep{State: "not_requested", ReasonCode: "storage_preflight_not_requested", NextAction: "none"}
	if incus.State == "configured" {
		// This is the SSH-observed Incus root driver, not a ZFS inventory
		// observation, disk topology conclusion, or scaling qualification.
		zfs.ConfiguredDriver = r.RootStorageDriver
	}
	if target.StoragePreflightDriver != "" {
		zfs.RequestedDriver = target.StoragePreflightDriver
		zfs.State, zfs.ReasonCode, zfs.NextAction = "observation_unavailable", "storage_observation_unavailable", "verify_evidence"
		if verifiedPlan != nil && verifiedPlan.InventoryVerified && verifiedPlan.TargetID == id &&
			verifiedPlan.RequestedDriver == target.StoragePreflightDriver &&
			!verifiedPlan.AutomaticStorageChange && !verifiedPlan.ZFSScalingQualified {
			zfs.State, zfs.ReasonCode, zfs.NextAction = verifiedPlan.Status, verifiedPlan.Status, verifiedPlan.Next
			zfs.InventoryVerified = true
			zfs.ImportedPoolCount = verifiedPlan.ImportedPoolCount
			switch verifiedPlan.Status {
			case "root_driver_unverified", "root_pool_unverified", "zfs_inventory_unverified":
				zfs.State = "observation_unavailable"
			}
		} else if plan, err := incussetup.PlanTier2ObservedDriver(id, incussetup.Tier2StorageIntent{Driver: target.StoragePreflightDriver}, r); err == nil {
			zfs.State, zfs.ReasonCode, zfs.NextAction = plan.Status, plan.Status, plan.Next
			switch plan.Status {
			case "root_driver_unverified", "root_pool_unverified", "zfs_inventory_unverified":
				zfs.State = "observation_unavailable"
			}
		}
		if target.StoragePreflightDriver == "zfs" && !zfs.InventoryVerified {
			zfs.Limitation = stockOpenZFSTopologyLimitation
			if target.InspectStoragePlan != nil || target.ObserveStoragePlan != nil {
				zfs.Limitation = "signed_zfs_witness_unavailable"
			}
		}
	}
	if (target.InspectStorage != nil || target.ObserveStorage != nil) && target.StoragePreflightDriver == "zfs" && ctx.Err() == nil {
		if incus.State != "observation_unavailable" && passiveStorageReviewed(r, passive) {
			zfs.PassiveStorage = &passive
			if r.State == "configured" && r.RootStorageDriver == "zfs" {
				if source, ok := passive.ConfiguredZFSSource(id, r); ok {
					zfs.ConfiguredZFS = &source
				}
			}
			// Passive tool and module evidence never covers imported pools,
			// physical GUIDs, importables, or Tier 1 qualification.
			if zfs.ReasonCode == "zfs_inventory_unverified" {
				zfs.ReasonCode, zfs.NextAction = "zfs_topology_not_observed", "review_passive_evidence"
			}
		} else if zfs.ReasonCode == "zfs_inventory_unverified" {
			zfs.ReasonCode, zfs.NextAction = "zfs_passive_probe_unavailable", "verify_fixed_probe_transport"
		}
	}
	monitor := incusSetupPreflightStep{State: "not_requested", ReasonCode: "monitor_source_not_configured", NextAction: "none"}
	if target.ObserveMonitor != nil {
		monitor = incusSetupPreflightStep{State: "observation_unavailable", ReasonCode: "monitor_observation_unavailable", NextAction: "verify_evidence"}
		if ctx.Err() == nil && incus.State != "observation_unavailable" {
			review := target.ObserveMonitor(ctx, id, target.Target, r)
			if ctx.Err() == nil {
				if observed, ok := projectIncusSetupMonitor(review); ok {
					monitor = observed
				}
			}
		}
	}
	// A producer from the same ordinary Incus inspection may witness only
	// the protected slot's metadata. This never stands in for the independent
	// monitor observer, and must not promote or contradict its health result.
	if ctx.Err() == nil && (monitor.State == "not_requested" || monitor.State == "observation_unavailable") &&
		incus.State != "observation_unavailable" && r.ResourceMonitorHint != nil && r.ResourceMonitorHint.Valid() {
		hint := *r.ResourceMonitorHint
		monitor = incusSetupPreflightStep{
			State: "observation_unavailable", ReasonCode: "monitor_artifact_present_unverified",
			NextAction: "verify_evidence", ArtifactHint: &hint,
		}
	}
	withholdStock := target.StoragePreflightDriver == "zfs" && r.Mutable()
	if withholdStock {
		zfs.NextAction = "review_zfs_without_stock_dir"
	}
	incus.Category = classifyIncusCategory(incus.State)
	if incus.State == "manual_review" {
		switch incus.ReasonCode {
		case "daemon_inactive", "retained_or_partial":
			incus.Category = "partial"
		}
	}
	zfs.Category = classifyStorageCategory(zfs.State)
	monitor.Category = classifyMonitorCategory(monitor.State)
	return incusSetupPreflight{Incus: incus, ZFS: zfs, Monitor: monitor, StockDirApplyWithheld: withholdStock}
}

func projectIncusSetupMonitor(r incussetup.Tier2MonitorReview) (incusSetupPreflightStep, bool) {
	var out incusSetupPreflightStep
	if r.Activation != incussetup.Tier2MonitorFixedSSH && r.Activation != incussetup.Tier2MonitorService {
		return out, false
	}
	var next string
	switch r.State {
	case incussetup.Tier2MonitorAbsent:
		next = "review_install"
	case incussetup.Tier2MonitorInactive:
		next = "review_start"
		if r.Activation == incussetup.Tier2MonitorFixedSSH {
			next = "review_wiring"
		}
	case incussetup.Tier2MonitorNotEnrolled:
		next = "review_enrollment"
	case incussetup.Tier2MonitorHealthUnknown, incussetup.Tier2MonitorStale:
		next = "review_health"
	case incussetup.Tier2MonitorMismatch:
		next = "review_ownership"
	case incussetup.Tier2MonitorReady:
		next = "preserve"
	}
	if next == "" || string(r.NextAction) != next {
		return out, false
	}
	if r.Lineage != "" && r.Lineage != "prepared_image" && r.Lineage != "existing_host" {
		return out, false
	}
	return incusSetupPreflightStep{
		State: string(r.State), ReasonCode: string(r.State), NextAction: next, Activation: string(r.Activation),
		Adopted: r.State == incussetup.Tier2MonitorReady && r.Adopted, Lineage: r.Lineage,
	}, true
}

// This is a display-only narrowing of the fixed transport's evidence, never
// the general complete-inventory classifier or an apply witness.
func passiveStorageReviewed(r incussetup.Report, v incussetup.Tier2StorageProbeEvidence) bool {
	if v.Imported != "unavailable" || v.Importables != "not_observed" ||
		v.IncusReobserved != (r.State == "configured") {
		return false
	}
	switch v.Tools {
	case "unknown", "present", "absent", "partial":
	default:
		return false
	}
	switch v.Module {
	case "unknown", "loaded", "unloaded":
		return true
	default:
		return false
	}
}
