package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

type bridgeSetupFixtureBackend struct {
	inspect func(incussetup.Target, time.Time) (BridgeSetupReview, error)
	receipt func(context.Context, incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error)
}

func (*bridgeSetupFixtureBackend) TargetID() string { return "server1" }
func (*bridgeSetupFixtureBackend) Binding() string  { return strings.Repeat("3", 64) }
func (b *bridgeSetupFixtureBackend) Inspect(_ context.Context, t incussetup.Target, _ incussetup.BridgeDependencyReview, now time.Time) (BridgeSetupReview, error) {
	return b.inspect(t, now)
}
func (b *bridgeSetupFixtureBackend) Receipt(ctx context.Context, a incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
	return b.receipt(ctx, a)
}

func TestReviewedBridgeLostReplyOnlyRecoversExactReceipt(t *testing.T) {
	h, store, readToken := fixture(t)
	ctx := context.Background()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	cred := strings.Repeat("c", 64)
	part := func(ch string) string { return strings.Repeat(ch, 64) }
	plan := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: plan.Address, Port: plan.Port, User: plan.AdminUser, HostKey: plan.HostKey, AdminFingerprint: plan.AdminKeyFingerprint}
	b := &bridgeSetupFixtureBackend{}
	var sends atomic.Int32
	var good atomic.Bool
	started := make(chan struct{})
	b.inspect = func(target incussetup.Target, now time.Time) (BridgeSetupReview, error) {
		p, err := incussetup.FreezeBridgeDependencyPlan(incussetup.BridgeDependencyPlanInput{
			TargetID: b.TargetID(), Target: target, RecipeSHA256: incussetup.RecipeHash(), ObservationNonce: part("1"),
			Daemon:             incussetup.BridgeDaemonObservation{State: "pristine_missing_dnsmasq", CertificateSHA256: part("2"), Version: "6.0.4"},
			NativeArchitecture: "amd64", ObservedAt: now, ExpiresAt: now.Add(time.Minute),
			Packages: []incussetup.BridgeDependencyPackage{
				{Name: "dnsmasq-base", Architecture: "amd64", Before: incussetup.BridgePackageAbsent, Action: incussetup.BridgePackageInstall, Version: "2.91-1",
					Archive: incussetup.DebianBridgeArchivePin{Suite: "trixie", ReleaseSHA256: part("4"), IndexSHA256: part("5"), ArchiveSHA256: part("6")}},
			},
		}, now)
		return BridgeSetupReview{Plan: p, Approve: func(id string, _ time.Time) (incussetup.BridgePrerequisiteApplyApproval, error) {
			return incussetup.BridgePrerequisiteApplyApproval{Statement: incussetup.BridgePrerequisiteApplyStatement{AttemptSHA256: id, PlanSHA256: p.ReviewDigest(), BeforeStatusSHA256: part("7")}, Signature: make([]byte, 64)}, nil
		}, Dispatch: func(ctx context.Context, a incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
			sends.Add(1)
			got, err := store.PendingPrerequisiteAttempt(ctx, b.TargetID(), b.Binding())
			raw, _ := json.Marshal(a)
			if err != nil || string(got.Approval) != string(raw) {
				t.Error("dispatch ran before exact intent committed", err)
			}
			close(started)
			return incussetup.BridgePrerequisiteApplyResult{}, errors.New("lost reply")
		}}, err
	}
	b.receipt = func(_ context.Context, a incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
		result := incussetup.BridgePrerequisiteApplyResult{State: incussetup.BridgeApplyVerifiedFiniteClosure, AttemptSHA256: a.Statement.AttemptSHA256, PlanSHA256: a.Statement.PlanSHA256, AfterStatusSHA256: part("8"), ClosureSHA256: part("9")}
		if !good.Load() {
			result.PlanSHA256 = part("0")
		}
		return result, nil
	}
	targets := map[string]IncusSetupTarget{b.TargetID(): {Target: target, Bridge: b, Inspect: func(context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
		return incussetup.Report{State: "pristine_missing_dnsmasq"}, incussetup.BridgeDependencyReview{}, nil
	}, Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
		t.Error("bridge should never run stock apply")
		return incussetup.Report{}, errors.New("unexpected")
	}}}
	stop, err := h.SetIncusSetup(targets, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { stop() }()
	request := func(action, extra, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(`{"target_id":"server1","action":"`+action+`"`+extra+`}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("bridge_review", "", readToken); w.Code != 401 {
		t.Fatalf("read-only token got %d", w.Code)
	}
	if w := request("bridge_receipt", "", cred); w.Code != 404 {
		t.Fatalf("no receipt got %d: %s", w.Code, w.Body)
	}
	fresh := func() string {
		t.Helper()
		w := request("bridge_review", "", cred)
		var reply struct {
			Plan bridgeSetupPlanView `json:"bridge_plan"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Plan.Package != "dnsmasq-base" || len(reply.Plan.Digest) != 64 {
			t.Fatalf("review: %d %s", w.Code, w.Body)
		}
		return reply.Plan.Digest
	}
	digest := fresh()
	if w := request("bridge_apply", `,"confirm_install":true,"review_digest":"`+part("0")+`"`, cred); w.Code != 409 {
		t.Fatalf("wrong review got %d", w.Code)
	}
	digest = fresh()
	apply := `,"confirm_install":true,"review_digest":"` + digest + `"`
	if w := request("bridge_apply", apply, cred); w.Code != 202 || !strings.Contains(w.Body.String(), `"status":"pending"`) {
		t.Fatalf("dispatch: %d %s", w.Code, w.Body)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("dispatch did not start")
	}
	stop()
	stop, err = h.SetIncusSetup(targets, cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct{ action, extra string }{{"bridge_apply", apply}, {"bridge_review", ""}, {"bridge_receipt", ""}} {
		if w := request(q.action, q.extra, cred); w.Code != 409 {
			t.Fatalf("%s did not hold: %d %s", q.action, w.Code, w.Body)
		}
	}
	if err := store.BeginIncusSetup(ctx, b.TargetID(), part("a")); err == nil {
		t.Fatal("stock apply crossed unresolved bridge intent")
	}
	good.Store(true)
	if w := request("bridge_receipt", "", cred); w.Code != 200 || !strings.Contains(w.Body.String(), "verified_finite_closure") {
		t.Fatalf("exact receipt %d %s", w.Code, w.Body)
	}
	good.Store(false)
	if w := request("bridge_receipt", "", cred); w.Code != 200 || sends.Load() != 1 {
		t.Fatalf("recovery dispatched again or failed retained receipt: %d, sends=%d", w.Code, sends.Load())
	}
	if err := store.BeginIncusSetup(ctx, b.TargetID(), part("a")); err != nil {
		t.Fatalf("separate stock confirmation cannot proceed after exact closure: %v", err)
	}
}

func TestReviewedBridgePreEffectSummaryAndActionableRefusal(t *testing.T) {
	h, store, _ := fixture(t)
	ctx := context.Background()
	if err := store.InitializeIncusSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializePrerequisiteJournal(ctx); err != nil {
		t.Fatal(err)
	}
	cred := strings.Repeat("d", 64)
	part := func(ch string) string { return strings.Repeat(ch, 64) }
	plan := bootstrapFixture(t).Plan
	target := incussetup.Target{Address: plan.Address, Port: plan.Port, User: plan.AdminUser, HostKey: plan.HostKey, AdminFingerprint: plan.AdminKeyFingerprint}

	refuseMode := true
	b := &bridgeSetupFixtureBackend{
		inspect: func(target incussetup.Target, now time.Time) (BridgeSetupReview, error) {
			p, err := incussetup.FreezeBridgeDependencyPlan(incussetup.BridgeDependencyPlanInput{
				TargetID: "server1", Target: target, RecipeSHA256: incussetup.RecipeHash(), ObservationNonce: part("1"),
				Daemon:             incussetup.BridgeDaemonObservation{State: "pristine_missing_dnsmasq", CertificateSHA256: part("2"), Version: "6.0.4"},
				NativeArchitecture: "amd64", ObservedAt: now, ExpiresAt: now.Add(time.Minute),
				Packages: []incussetup.BridgeDependencyPackage{
					{Name: "dnsmasq-base", Architecture: "amd64", Before: incussetup.BridgePackageAbsent, Action: incussetup.BridgePackageInstall, Version: "2.91-1",
						Archive: incussetup.DebianBridgeArchivePin{Suite: "trixie", ReleaseSHA256: part("4"), IndexSHA256: part("5"), ArchiveSHA256: part("6")}},
				},
			}, now)
			if err != nil {
				return BridgeSetupReview{}, err
			}
			if refuseMode {
				return BridgeSetupReview{
					Plan: p,
					EffectSummary: &incussetup.BridgeArchiveEffectSummary{
						ArchiveSHA256: part("6"), Package: "dnsmasq-base", Version: "2.91-1", Architecture: "amd64",
						AffectedFileCount: 2, MaintainerScripts: []string{"postinst"}, StaticDeclarationsOnly: false,
					},
					Refusal: &incussetup.BridgeEffectPlanRefusal{
						Code: incussetup.RefusalMaintainerScripts, Reason: "package ships maintainer scripts", Detail: []string{"postinst"},
					},
				}, nil
			}
			return BridgeSetupReview{
				Plan: p,
				EffectSummary: &incussetup.BridgeArchiveEffectSummary{
					ArchiveSHA256: part("6"), Package: "dnsmasq-base", Version: "2.91-1", Architecture: "amd64",
					AffectedFileCount: 2, AffectedDirCount: 1, AffectedSymlinkCount: 1, DependencyCount: 1, StaticDeclarationsOnly: false,
				},
				Approve: func(id string, _ time.Time) (incussetup.BridgePrerequisiteApplyApproval, error) {
					return incussetup.BridgePrerequisiteApplyApproval{Statement: incussetup.BridgePrerequisiteApplyStatement{AttemptSHA256: id, PlanSHA256: p.ReviewDigest(), BeforeStatusSHA256: part("7")}, Signature: make([]byte, 64)}, nil
				},
				Dispatch: func(context.Context, incussetup.BridgePrerequisiteApplyApproval) (incussetup.BridgePrerequisiteApplyResult, error) {
					return incussetup.BridgePrerequisiteApplyResult{}, errors.New("unused")
				},
			}, nil
		},
	}
	stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{
		"server1": {
			Target: target, Bridge: b,
			Inspect: func(context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
				return incussetup.Report{State: "pristine_missing_dnsmasq"}, incussetup.BridgeDependencyReview{}, nil
			},
			Execute: func(context.Context, *incussetup.Report) (incussetup.Report, error) {
				return incussetup.Report{}, errors.New("unexpected")
			},
		},
	}, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+cred)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. Archive with maintainer scripts fails closed with 409 + structured refusal code and caches no review.
	w := post(`{"target_id":"server1","action":"bridge_review"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"maintainer_scripts_require_confined_runtime"`) {
		t.Fatalf("expected structured pre-effect refusal 409, got %d %s", w.Code, w.Body.String())
	}
	if w := post(`{"target_id":"server1","action":"bridge_apply","confirm_install":true,"review_digest":"` + part("a") + `"}`); w.Code != 409 {
		t.Fatalf("apply succeeded after refusal: %d", w.Code)
	}

	// 2. Confined archive returns 200 with frozen effect_summary.
	refuseMode = false
	w = post(`{"target_id":"server1","action":"bridge_review"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"affected_file_count":2`) || !strings.Contains(w.Body.String(), `"static_declarations_only":false`) {
		t.Fatalf("expected 200 with effect_summary, got %d %s", w.Code, w.Body.String())
	}
}
