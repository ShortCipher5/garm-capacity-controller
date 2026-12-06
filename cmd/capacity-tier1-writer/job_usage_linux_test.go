//go:build linux

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestWriterJobUsageRequiresScopedSeparateHistoryAndLoopback(t *testing.T) {
	c := writerJobUsageConfig{
		Dashboard: writerJobUsageDashboardConfig{
			Listen: "127.0.0.1:9444", Token: "/private/token", Assets: "/private/assets",
			TLS: securefiles.TLSFiles{Certificate: "/private/cert", Key: "/private/key"},
		},
		GitHubConfig: "/private/github", Repositories: []demandobserver.CIHealthRepositoryPin{{GarmID: "repo-1", GitHubID: 1}},
		History: jobUsageDirectory{"/private/history", 1, 2}, HistoryDigest: strings.Repeat("a", 64),
		Usage: jobUsageDirectory{"/private/usage", 1, 3}, Workflows: []jobUsageWorkflow{{Repository: 1, Workflow: 2}},
	}
	if !c.valid() {
		t.Fatal("scoped writer history refused")
	}
	for _, mutate := range []func(*writerJobUsageConfig){
		func(c *writerJobUsageConfig) { c.Usage = c.History },
		func(c *writerJobUsageConfig) { c.Workflows = []jobUsageWorkflow{{Repository: 3, Workflow: 2}} },
		func(c *writerJobUsageConfig) { c.Dashboard.Listen = "0.0.0.0:9444" },
		func(c *writerJobUsageConfig) { c.HistoryDigest = "" },
	} {
		bad := c
		mutate(&bad)
		if bad.valid() {
			t.Fatal("unscoped history or dashboard configuration passed")
		}
	}
}

func TestWriterUsageViewRefusesWritesAndFencedAuthorizedReads(t *testing.T) {
	called := false
	active := false
	view := readOnlyUsageDashboard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }), "token",
		func(context.Context) bool { return active })
	check := func(method, path string, auth []string, want int, calledHandler bool) string {
		t.Helper()
		called = false
		req := httptest.NewRequest(method, "https://localhost"+path, nil)
		for _, value := range auth {
			req.Header.Add("Authorization", value)
		}
		w := httptest.NewRecorder()
		view.ServeHTTP(w, req)
		if w.Code != want || called != calledHandler {
			t.Fatalf("%s %s: response %d, reached dashboard %t", method, path, w.Code, called)
		}
		return w.Body.String()
	}
	auth := []string{"Bearer token"}
	const overview = "/admin/api/v1/overview"
	const history = "/admin/api/v1/ci-health"
	check(http.MethodPost, history, auth, http.StatusMethodNotAllowed, false)
	check(http.MethodGet, history, nil, http.StatusUnauthorized, false)
	check(http.MethodGet, history, []string{"Bearer token", "Bearer token"}, http.StatusUnauthorized, false)
	check(http.MethodGet, history, auth, http.StatusServiceUnavailable, false)
	check(http.MethodGet, overview, auth, http.StatusServiceUnavailable, false)
	active = true
	check(http.MethodGet, history, auth, http.StatusOK, true)
	check(http.MethodGet, "/admin/api/v1/hosts", auth, http.StatusNotFound, false)
	check(http.MethodGet, "/admin/api/v1/profiles", auth, http.StatusNotFound, false)
	check(http.MethodGet, "/assets/admin.js", nil, http.StatusOK, true)
	if body := check(http.MethodGet, overview, auth, http.StatusOK, false); body != "{\"mode\":\"ci-health-only\",\"ci_health_available\":true}\n" {
		t.Fatalf("usage-only overview included unexpected data: %s", body)
	}
}

func TestWriterUsageWithdrawsOnUnknownAndRetiresOnlyOnPositiveFence(t *testing.T) {
	life, cancel := context.WithCancel(t.Context())
	defer cancel()
	withdrawn := 0
	withdraw := func() { withdrawn++ }
	if checkWriterUsagePublication(admission.ErrTier1NotActivated, withdraw, cancel) || life.Err() != nil || withdrawn != 1 {
		t.Fatal("unverified authority must withdraw publication without stopping mandatory lifecycle")
	}
	if !checkWriterUsagePublication(nil, withdraw, cancel) || life.Err() != nil || withdrawn != 1 {
		t.Fatal("same authority should resume publication without restarting lifecycle")
	}
	if checkWriterUsagePublication(jobobserver.ErrBoundWriterWithdrawn, withdraw, cancel) || life.Err() != context.Canceled || withdrawn != 2 {
		t.Fatal("positive lost authority must withdraw and permanently retire")
	}
}
