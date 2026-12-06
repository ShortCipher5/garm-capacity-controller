//go:build linux

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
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
	check := func(method string, want int, calledHandler bool) {
		t.Helper()
		called = false
		req := httptest.NewRequest(method, "https://localhost/admin/api/v1/ci-health", nil)
		req.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		view.ServeHTTP(w, req)
		if w.Code != want || called != calledHandler {
			t.Fatalf("response %d, reached dashboard %t", w.Code, called)
		}
	}
	check(http.MethodPost, http.StatusMethodNotAllowed, false)
	check(http.MethodGet, http.StatusServiceUnavailable, false)
	active = true
	check(http.MethodGet, http.StatusOK, true)
}
