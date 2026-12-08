package adminview

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestIncusSetupProjectsExactAdvisoryPreflightUnderOriginalToken(t *testing.T) {
	h, store, readToken := fixture(t)
	if err := store.InitializeIncusSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	no, reads := false, 0
	report := incussetup.Report{
		Nonce: strings.Repeat("1", 64), State: "configured", Version: "6.0.4", Outcome: "observed",
		Eligible: &no, Certificate: strings.Repeat("a", 64), RootStorageDriver: "dir", IncusPreflightReason: "configured_preserve",
	}
	token := strings.Repeat("b", 64)
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {
		Target: target, StoragePreflightDriver: "zfs",
		Execute: func(_ context.Context, previous *incussetup.Report) (incussetup.Report, error) {
			if previous != nil {
				t.Fatal("inspection became a mutation")
			}
			reads++
			return report, nil
		},
	}}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(cred, data string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+cred)
		h.ServeHTTP(w, r)
		return w
	}
	body := `{"target_id":"server1","action":"inspect"}`
	if w := send(readToken, body); w.Code != 401 || reads != 0 {
		t.Fatalf("ordinary read token saw privileged inventory: %d, %d reads", w.Code, reads)
	}
	if w := send(token, `{"target_id":"server1","action":"inspect","storage_preflight_driver":"dir"}`); w.Code != 400 || reads != 0 {
		t.Fatalf("browser supplied storage intent: %d, %d reads", w.Code, reads)
	}
	w := send(token, body)
	var reply struct {
		Preflight incusSetupPreflight `json:"host_preflight"`
		Digest    string              `json:"review_digest"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reads != 1 || reply.Digest != "" {
		t.Fatalf("no one-shot advisory inspection: %d %s (%d reads)", w.Code, w.Body.String(), reads)
	}
	if reply.Preflight.Incus.State != "configured" || reply.Preflight.Incus.ReasonCode != "configured_preserve" ||
		reply.Preflight.ZFS.State != "wrong_driver" || reply.Preflight.ZFS.ConfiguredDriver != "dir" ||
		reply.Preflight.ZFS.RequestedDriver != "zfs" || reply.Preflight.Monitor.State != "not_requested" {
		t.Fatalf("unsafe or incomplete projection: %+v", reply.Preflight)
	}
}

func TestIncusSetupMissingSourcesDoNotInventInventory(t *testing.T) {
	no := false
	r := incussetup.Report{
		Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "missing", Version: "6.0.4",
		Eligible: &no, IncusPreflightReason: "clean_candidate",
	}
	ctx := t.Context()
	p := projectIncusSetupPreflight(ctx, "server1", IncusSetupTarget{}, r, incussetup.Tier2StorageProbeEvidence{})
	if p.Incus.State != "missing" || p.ZFS.State != "not_requested" || p.Monitor.State != "not_requested" {
		t.Fatalf("empty deployment inventory falsely observed: %+v", p)
	}
	tgt := IncusSetupTarget{
		StoragePreflightDriver: "zfs",
		ObserveMonitor: func(context.Context, string, incussetup.Target, incussetup.Report) incussetup.Tier2MonitorReview {
			return incussetup.Tier2MonitorReview{State: incussetup.Tier2MonitorUnknown, NextAction: "verify_evidence"}
		},
	}
	p = projectIncusSetupPreflight(ctx, "server1", tgt, r, incussetup.Tier2StorageProbeEvidence{})
	if p.ZFS.State != "observation_unavailable" || p.ZFS.ReasonCode != "zfs_inventory_unverified" ||
		p.Monitor.State != "observation_unavailable" {
		t.Fatalf("commissioned but missing evidence inferred absence: %+v", p)
	}
	if row, ok := projectIncusSetupMonitor(incussetup.Tier2MonitorReview{
		State: incussetup.Tier2MonitorInactive, NextAction: "review_start", Activation: incussetup.Tier2MonitorFixedSSH,
	}); ok || row.NextAction != "" {
		t.Fatalf("fixed SSH incorrectly called a service: %+v", row)
	}
}

func TestIncusSetupZFSIntentNeverIssuesOrSpendsStockDirApproval(t *testing.T) {
	for _, state := range []string{"missing", "pristine"} {
		t.Run(state, func(t *testing.T) {
			h, store, _ := fixture(t)
			if err := store.InitializeIncusSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			b := bootstrapFixture(t).Plan
			target := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
			no := false
			report := incussetup.Report{Nonce: strings.Repeat("1", 64), State: state, Version: "6.0.4", Outcome: "observed", Eligible: &no}
			token := strings.Repeat("b", 64)
			stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": {
				Target: target, StoragePreflightDriver: "zfs",
				Execute: func(_ context.Context, previous *incussetup.Report) (incussetup.Report, error) {
					if previous != nil {
						t.Error("ZFS intent fell back to stock dir")
					}
					return report, nil
				},
			}}, token)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			send := func(data string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(data))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer "+token)
				h.ServeHTTP(w, r)
				return w
			}
			w := send(`{"target_id":"server1","action":"inspect"}`)
			var reply struct {
				Preflight incusSetupPreflight `json:"host_preflight"`
				Digest    string              `json:"review_digest"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Digest != "" ||
				!reply.Preflight.StockDirApplyWithheld || reply.Preflight.ZFS.NextAction != "review_zfs_without_stock_dir" {
				t.Fatalf("stock approval not withheld: %d %s", w.Code, w.Body.String())
			}
			digest := target.Review(report)
			h.incusSetup.mu.Lock()
			h.incusSetup.reviews["server1"] = setupReview{report, digest, time.Now().Add(time.Minute)}
			h.incusSetup.mu.Unlock()
			w = send(`{"target_id":"server1","action":"apply","confirm_install":true,"review_digest":"` + digest + `"}`)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "stock dir setup is withheld") {
				t.Fatalf("cached stock approval not refused: %d %s", w.Code, w.Body.String())
			}
			attempt, held, err := store.IncusSetupStatus(t.Context(), "server1")
			if err != nil || held || attempt.Status != "" {
				t.Fatalf("blocked fallback created intent: %+v %t %v", attempt, held, err)
			}
		})
	}
}

func TestIncusSetupPassiveStorageDoesNotClaimTopologyOrReleaseNoFallback(t *testing.T) {
	no := false
	r := incussetup.Report{
		Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "configured", Version: "6.0.4",
		Certificate: strings.Repeat("a", 64), RootStorageDriver: "zfs", Eligible: &no,
	}
	tgt := IncusSetupTarget{StoragePreflightDriver: "zfs",
		InspectStorage: func(context.Context) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
			t.Fatal("projection must not invoke another inspection")
			return incussetup.Report{}, incussetup.Tier2StorageProbeEvidence{}, nil
		}}
	empty := incussetup.Tier2StorageProbeEvidence{}
	p := projectIncusSetupPreflight(t.Context(), "server1", tgt, r, empty)
	if p.ZFS.State != "observation_unavailable" || p.ZFS.ReasonCode != "zfs_passive_probe_unavailable" ||
		p.ZFS.PassiveStorage != nil || p.Monitor.State != "not_requested" {
		t.Fatalf("missing fixed receiver reported healthy: %+v", p)
	}
	passive := incussetup.Tier2StorageProbeEvidence{
		Tools: "present", Module: "loaded", Imported: "unavailable", Importables: "not_observed", IncusReobserved: true,
	}
	p = projectIncusSetupPreflight(t.Context(), "server1", tgt, r, passive)
	if p.ZFS.State != "observation_unavailable" || p.ZFS.ReasonCode != "zfs_topology_not_observed" ||
		p.ZFS.PassiveStorage == nil || *p.ZFS.PassiveStorage != passive || p.ZFS.ConfiguredZFS != nil || p.StockDirApplyWithheld {
		t.Fatalf("passive evidence overclaimed or was lost: %+v", p)
	}
	passive.Imported = "complete"
	if p := projectIncusSetupPreflight(t.Context(), "server1", tgt, r, passive); p.ZFS.PassiveStorage != nil {
		t.Fatal("whole topology was accepted from the passive path")
	}
	r.State, r.RootStorageDriver, r.Certificate = "pristine", "", ""
	passive.Imported, passive.IncusReobserved = "unavailable", false
	p = projectIncusSetupPreflight(t.Context(), "server1", tgt, r, passive)
	if p.ZFS.PassiveStorage == nil || !p.StockDirApplyWithheld || p.ZFS.NextAction != "review_zfs_without_stock_dir" {
		t.Fatalf("positive passive evidence released no-fallback gate: %+v", p)
	}
}

func TestIncusSetupFixedStorageUsesSingleOwnedInspection(t *testing.T) {
	h, store, readToken := fixture(t)
	if err := store.InitializeIncusSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := bootstrapFixture(t).Plan
	physical := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint}
	no, reads := false, 0
	report := incussetup.Report{
		Nonce: strings.Repeat("1", 64), State: "pristine", Version: "6.0.4", Outcome: "observed", Eligible: &no,
	}
	evidence := incussetup.Tier2StorageProbeEvidence{
		Tools: "present", Module: "unloaded", Imported: "unavailable", Importables: "not_observed",
	}
	tgt := IncusSetupTarget{
		Target: physical, StoragePreflightDriver: "zfs",
		Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
			t.Fatal("fixed storage route repeated ordinary SSH or attempted apply")
			return incussetup.Report{}, nil
		},
		InspectStorage: func(ctx context.Context) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 10*time.Second {
				t.Fatal("fixed storage route lost outer inspection budget")
			}
			reads++
			return report, evidence, nil
		},
	}
	token := strings.Repeat("b", 64)
	tgt.Inspect = func(context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
		return report, incussetup.BridgeDependencyReview{}, nil
	}
	if stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": tgt}, token); err == nil {
		stop()
		t.Fatal("two separate owners accepted for a single inspection")
	}
	tgt.Inspect = nil
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": tgt}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	send := func(cred, data string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+cred)
		h.ServeHTTP(w, r)
		return w
	}
	body := `{"target_id":"server1","action":"inspect"}`
	if w := send(readToken, body); w.Code != 401 || reads != 0 {
		t.Fatalf("unprivileged token selected fixed storage observer: %d reads=%d", w.Code, reads)
	}
	if w := send(token, `{"target_id":"server1","action":"inspect","receipt_sha256":"synthetic"}`); w.Code != 400 || reads != 0 {
		t.Fatalf("browser-supplied receipt reached fixed observer: %d reads=%d", w.Code, reads)
	}
	w := send(token, body)
	var reply struct {
		Preflight incusSetupPreflight `json:"host_preflight"`
		Digest    string              `json:"review_digest"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reads != 1 || reply.Digest != "" ||
		!reply.Preflight.StockDirApplyWithheld || reply.Preflight.ZFS.PassiveStorage == nil || *reply.Preflight.ZFS.PassiveStorage != evidence {
		t.Fatalf("fixed storage projection lost scope or created authority: %d %s reads=%d", w.Code, w.Body.String(), reads)
	}
	stop()
	tgt.InspectStorage = nil
	prerequisiteReads := 0
	tgt.Inspect = func(context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
		prerequisiteReads++
		return report, incussetup.BridgeDependencyReview{}, nil
	}
	tgt.ObserveStorage = func(_ context.Context, actual incussetup.Report) incussetup.Tier2StorageProbeEvidence {
		if actual.Nonce != report.Nonce || prerequisiteReads != 1 {
			t.Fatal("passive follow-up lost the exact prerequisite inspection")
		}
		return evidence
	}
	stopComposed, err := h.SetIncusSetup(map[string]IncusSetupTarget{"server1": tgt}, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stopComposed()
	w = send(token, body)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || prerequisiteReads != 1 || reply.Digest != "" ||
		reply.Preflight.ZFS.InventoryVerified || reply.Preflight.ZFS.PassiveStorage == nil || *reply.Preflight.ZFS.PassiveStorage != evidence {
		t.Fatalf("composed passive storage failed or gained authority: %d %s", w.Code, w.Body.String())
	}
}

func TestIncusSetupMonitorArtifactHintDoesNotOverrideSourceOrClaimHealth(t *testing.T) {
	no := false
	r := incussetup.Report{
		Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "pristine", Version: "6.0.4", Eligible: &no,
	}
	emptyStorage := incussetup.Tier2StorageProbeEvidence{}
	project := func(tgt IncusSetupTarget) incusSetupPreflightStep {
		return projectIncusSetupPreflight(t.Context(), "server1", tgt, r, emptyStorage).Monitor
	}
	if got := project(IncusSetupTarget{}); got.State != "not_requested" || got.ArtifactHint != nil {
		t.Fatalf("missing optional hint inferred absence: %+v", got)
	}
	hint := incussetup.ResourceMonitorHint{State: "present_unverified", Collector: incussetup.Tier2PressureCollector}
	r.ResourceMonitorHint = &hint
	if got := project(IncusSetupTarget{}); got.State != "observation_unavailable" ||
		got.ReasonCode != "monitor_artifact_present_unverified" || got.NextAction != "verify_evidence" ||
		got.Activation != "" || got.ArtifactHint == nil || *got.ArtifactHint != hint {
		t.Fatalf("artifact-only state overclaimed or lost: %+v", got)
	}
	for _, review := range []incussetup.Tier2MonitorReview{
		{State: incussetup.Tier2MonitorReady, NextAction: "preserve", Activation: incussetup.Tier2MonitorFixedSSH},
		{State: incussetup.Tier2MonitorAbsent, NextAction: "review_install", Activation: incussetup.Tier2MonitorFixedSSH},
	} {
		tgt := IncusSetupTarget{ObserveMonitor: func(context.Context, string, incussetup.Target, incussetup.Report) incussetup.Tier2MonitorReview {
			return review
		}}
		if got := project(tgt); got.State != string(review.State) || got.ArtifactHint != nil {
			t.Fatalf("unverified hint overrode or contradicted commissioned source: %+v", got)
		}
	}
	hint.Collector = "foreign"
	if got := project(IncusSetupTarget{}); got.State != "not_requested" || got.ArtifactHint != nil {
		t.Fatalf("foreign artifact evidence accepted: %+v", got)
	}
}

func TestIncusSetupPreflightProjectsAuthoritativeZFSPlanAndIndependentCategories(t *testing.T) {
	no := false
	ctx := t.Context()

	// 1. Stock OpenZFS site without authoritative witness reports exact limitation & unknown category.
	rPristine := incussetup.Report{
		Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "pristine", Version: "6.0.4",
		Eligible: &no, IncusPreflightReason: "ready_for_initialization",
	}
	stockZFS := projectIncusSetupPreflightWithPlan(ctx, "server1", IncusSetupTarget{
		StoragePreflightDriver: "zfs",
	}, rPristine, incussetup.Tier2StorageProbeEvidence{}, nil)
	if stockZFS.Incus.Category != "clean" || stockZFS.ZFS.Category != "unknown" ||
		stockZFS.ZFS.Limitation != stockOpenZFSTopologyLimitation || !stockZFS.StockDirApplyWithheld ||
		stockZFS.Monitor.Category != "not_requested" {
		t.Fatalf("stock ZFS limitation/categories wrong: %+v", stockZFS)
	}

	// 2. Authoritative verified ZFS witness classifies exact states without stock limitation and never claims Tier 1 qualification.
	for _, tc := range []struct {
		name     string
		status   string
		next     string
		pools    int
		wantCat  string
		incusRep incussetup.Report
	}{
		{
			name: "clean_zfs", status: "zfs_no_tools_or_pools", next: "manual_prerequisite_review",
			wantCat: "clean", incusRep: rPristine,
		},
		{
			name: "configured_exact_zfs", status: "zfs_existing_exact_root", next: "keep_existing_binding_independent_scaling_qualification_required",
			pools: 1, wantCat: "configured",
			incusRep: incussetup.Report{
				Nonce: strings.Repeat("1", 64), Outcome: "observed", State: "configured", Version: "6.0.4",
				Eligible: &no, Certificate: strings.Repeat("a", 64), RootStorageDriver: "zfs", IncusPreflightReason: "configured_preserve",
			},
		},
		{
			name: "partial_importable", status: "zfs_partial_or_importable", next: "leave_devices_untouched_operator_review",
			wantCat: "partial", incusRep: rPristine,
		},
		{
			name: "foreign_conflicting", status: "zfs_foreign_topology", next: "leave_foreign_pool_untouched",
			pools: 1, wantCat: "foreign_conflicting", incusRep: rPristine,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := incussetup.Tier2StoragePlan{
				TargetID: "server1", RequestedDriver: "zfs", Status: tc.status, Next: tc.next,
				ImportedPoolCount: tc.pools, InventoryVerified: true,
			}
			got := projectIncusSetupPreflightWithPlan(ctx, "server1", IncusSetupTarget{
				StoragePreflightDriver: "zfs",
			}, tc.incusRep, incussetup.Tier2StorageProbeEvidence{}, &plan)
			if got.ZFS.State != tc.status || got.ZFS.Category != tc.wantCat || !got.ZFS.InventoryVerified ||
				got.ZFS.ImportedPoolCount != tc.pools || got.ZFS.Limitation != "" {
				t.Fatalf("authoritative ZFS projection mismatch: %+v", got.ZFS)
			}
		})
	}
}
