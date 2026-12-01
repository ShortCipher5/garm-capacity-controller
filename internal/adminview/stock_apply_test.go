package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
)

type stockApplyViewFixture struct {
	view  brokerinput.StockApplyView
	err   error
	reads int
}

func (f *stockApplyViewFixture) StockApplyView(context.Context) (brokerinput.StockApplyView, error) {
	f.reads++
	return f.view, f.err
}

func pausedStockApplyView() brokerinput.StockApplyView {
	reason := func(action string, enabled bool, why string) brokerinput.StockApplyActionView {
		return brokerinput.StockApplyActionView{Action: action, Enabled: enabled, Reason: why}
	}
	return brokerinput.StockApplyView{
		Scope:  strings.Repeat("b", 64),
		State:  brokerinput.StockApplyStatePausedMaintenance,
		Reason: "operator_pause_active",
		Paused: true,
		Actions: []brokerinput.StockApplyActionView{
			reason("apply", false, "operator_pause_active"),
			reason("withdraw_proposal", false, "operator_pause_active"),
			reason("pause", false, "already_paused"),
			reason("resume", true, "lifts_local_pause_only"),
			reason("resolve_outcome", false, "operator_pause_active"),
			reason("rollback", false, "operator_pause_active"),
		},
		Charged: brokerinput.StockApplyChargedView{Runners: 0, Reason: "no recorded apply operation; ledger accounting is unchanged"},
		Resume:  brokerinput.StockApplyResumeView{LiftPause: true, Ready: false, Reason: "pause_must_be_lifted_first"},
		Capability: brokerinput.StockApplyCapabilityVerdict{Supported: false, Refusals: []brokerinput.StockApplyRefusal{
			{Code: brokerinput.StockApplyRefusalStockObserveOnly, Detail: "stock_garm_v0_2_1"},
		}},
	}
}

func TestStockApplyReadOnlyRouteServesAttachedSource(t *testing.T) {
	h, _, token := fixture(t)
	const path = "/admin/api/v1/stock-apply"
	if w := request(t, h, "GET", path, token); w.Code != 404 {
		t.Fatal("unconfigured route served state", w.Code)
	}
	source := &stockApplyViewFixture{view: pausedStockApplyView()}
	h.SetStockApplyViewSource(source)
	for _, check := range []struct {
		method, token string
		code          int
	}{{"GET", "", 401}, {"POST", token, 405}, {"DELETE", token, 405}} {
		if w := request(t, h, check.method, path, check.token); w.Code != check.code {
			t.Fatal(w.Code)
		}
	}
	if source.reads != 0 {
		t.Fatal("unauthorized or mutating call observed source")
	}
	w := request(t, h, "GET", path, token)
	if w.Code != 200 || source.reads != 1 {
		t.Fatal(w.Code, source.reads)
	}
	var got brokerinput.StockApplyView
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.State != brokerinput.StockApplyStatePausedMaintenance ||
		got.Reason != "operator_pause_active" || !got.Paused || len(got.Actions) != 6 || got.Scope != strings.Repeat("b", 64) {
		t.Fatal(w.Body.String())
	}
	for _, action := range got.Actions {
		if action.Action == "apply" && action.Enabled {
			t.Fatal("mutating action enabled")
		}
	}
}

func TestStockApplyRouteFailsClosedAndAdvertisesAvailability(t *testing.T) {
	h, _, token := fixture(t)
	const path = "/admin/api/v1/stock-apply"
	failing := &stockApplyViewFixture{err: errors.New("journal unavailable")}
	h.SetStockApplyViewSource(failing)
	if w := request(t, h, "GET", path, token); w.Code != 503 {
		t.Fatal("unreadable journal rendered state", w.Code)
	}
	w := request(t, h, "GET", "/admin/api/v1/overview", token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"stock_apply_available":true`) {
		t.Fatal("overview did not advertise attached source", w.Body.String())
	}
	other, _, otherToken := fixture(t)
	if w := request(t, other, "GET", "/admin/api/v1/overview", otherToken); w.Code != 200 ||
		strings.Contains(w.Body.String(), "stock_apply_available") {
		t.Fatal("unconfigured overview advertised the route", w.Body.String())
	}
}
