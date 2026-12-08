package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestPreparedConfiguredDiagnosticIsOptionalAndDoesNotMintAuthority(t *testing.T) {
	for _, scenario := range []string{"default off", "display", "withdrawn", "unverified route", "already held", "held after witness", "wrong storage", "unsafe diagnostics"} {
		t.Run(scenario, func(t *testing.T) {
			h, store, _ := fixture(t)
			ctx := context.Background()
			if err := store.InitializeIncusSetup(ctx); err != nil {
				t.Fatal(err)
			}
			const targetID = "clean-target"
			b := bootstrapFixture(t).Plan
			der := []byte("fixture-only connector")
			leaf := sha256.Sum256(der)
			setupTarget := incussetup.Target{Address: b.Address, Port: b.Port, User: b.AdminUser, HostKey: b.HostKey, AdminFingerprint: b.AdminKeyFingerprint,
				Bootstrap: &incussetup.ConnectorBootstrap{Project: "setup-stock", Listen: "10.1.0.2:8443", Fingerprint: hex.EncodeToString(leaf[:]), PublicDER: base64.StdEncoding.EncodeToString(der)}}
			token, digest := strings.Repeat("b", 64), strings.Repeat("a", 64)
			if err := store.BeginIncusSetup(ctx, targetID, digest); err != nil {
				t.Fatal(err)
			}
			if scenario != "already held" {
				if err := store.FinishIncusSetup(ctx, targetID, digest, "verified"); err != nil {
					t.Fatal(err)
				}
			}
			no := false
			report := incussetup.Report{State: "configured", Outcome: "observed", Version: "6.0.4", RootStorageDriver: "dir", Eligible: &no}
			if scenario == "wrong storage" {
				report.RootStorageDriver = "zfs"
			}
			target := IncusSetupTarget{
				Target: setupTarget, Profile: "setup-stock", StoragePreflightDriver: "dir",
				Execute: func(_ context.Context, prior *incussetup.Report) (incussetup.Report, error) {
					if prior != nil {
						t.Fatal("inspect entered the apply path")
					}
					return report, nil
				},
				CleanBaselineReview: func(incussetup.Report) string {
					t.Fatal("configured diagnostic attempted to mint review")
					return ""
				},
				EnrollFresh: func(context.Context, string, incussetup.Report) error {
					t.Fatal("diagnostic attempted enrollment")
					return nil
				},
				VerifyRoute: func(context.Context, string, string) bool { return scenario != "unverified route" },
			}
			invoked := 0
			if scenario != "default off" {
				target.ObservePreparedConfigured = func(ctx context.Context, r incussetup.Report, a admission.IncusSetupAttempt) (IncusSetupPreparedDiagnostic, bool) {
					invoked++
					if a.Target != targetID || a.Digest != digest || a.Status != "verified" || r.State != "configured" {
						t.Fatalf("diagnostic received wrong scope: %+v %+v", r, a)
					}
					if scenario == "held after witness" {
						if err := store.BeginIncusSetup(ctx, targetID, strings.Repeat("d", 64)); err != nil {
							t.Fatal(err)
						}
					}
					if scenario == "withdrawn" {
						return IncusSetupPreparedDiagnostic{}, false
					}
					pool := "garm-dir"
					if scenario == "unsafe diagnostics" {
						pool = "../unsafe"
					}
					return IncusSetupPreparedDiagnostic{pool, "6.0.4-2+deb13u1", "2.91-1"}, true
				}
			}
			stop, err := h.SetIncusSetup(map[string]IncusSetupTarget{targetID: target}, token)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			req := httptest.NewRequest("POST", "https://127.0.0.1/admin/api/v1/incus-setup", strings.NewReader(`{"target_id":"clean-target","action":"inspect"}`))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var reply struct {
				Diagnostic *IncusSetupPreparedDiagnostic `json:"prepared_configured_diagnostic"`
				Review     string                        `json:"review_digest"`
				Report     incussetup.Report             `json:"report"`
				Hold       bool                          `json:"unresolved_installation_hold"`
				Route      string                        `json:"connector_route"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Review != "" ||
				reply.Report.State != "configured" || reply.Report.Eligible == nil || *reply.Report.Eligible {
				t.Fatalf("ordinary inspection changed: %d %s", w.Code, w.Body)
			}
			want := scenario == "display"
			if (reply.Diagnostic != nil) != want || want && reply.Diagnostic.RootPool != "garm-dir" ||
				strings.Contains(w.Body.String(), "package_state_sha256") || strings.Contains(w.Body.String(), "clean_baseline_receipt") {
				t.Fatalf("unqualified or private diagnostic included: %s", w.Body)
			}
			expectInvoked := want || scenario == "withdrawn" || scenario == "held after witness" || scenario == "unsafe diagnostics"
			if (invoked == 1) != expectInvoked {
				t.Fatalf("diagnostic authorization gate: invoked=%d", invoked)
			}
			if scenario == "held after witness" && (!reply.Hold || reply.Route == "authenticated_same_daemon") {
				t.Fatalf("held journal advanced a previously authenticated route: %s", w.Body)
			}
			if scenario == "withdrawn" && reply.Route != "authenticated_same_daemon" {
				t.Fatalf("diagnostic withdrawal broke ordinary inspection: %s", w.Body)
			}
		})
	}
}
