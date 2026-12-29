package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func matrixPeer(label string) *x509.Certificate {
	return &x509.Certificate{Raw: []byte(label), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
}
func matrixRequest(method, path, token string, cert *x509.Certificate) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
	if cert != nil {
		r.TLS.PeerCertificates = []*x509.Certificate{cert}
		r.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Origin", "https://"+r.Host)
	r.Header.Set("Content-Type", "application/json")
	return r
}

// Use the actual listener and control guards. Synthetic actions report dispatch
// without invoking an installed backend or attempting a real mutation.
func TestOperatorListenerMatrix(t *testing.T) {
	data, err := os.ReadFile("../../docs/operator-permissions.json")
	var rows map[string]string
	if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) == 0 {
		t.Fatal("missing permission matrix")
	}
	checkControlRegistration(t, rows)
	operator, team, expired := matrixPeer("operator"), matrixPeer("team"), matrixPeer("expired")
	expired.NotAfter = time.Now().Add(-time.Minute)
	param := regexp.MustCompile(`\{[^}]+\}`)
	for key, role := range rows {
		t.Run(key, func(t *testing.T) {
			method, path, _ := strings.Cut(key, " ")
			path = param.ReplaceAllString(path, "fixture")
			active := true
			current := func(context.Context) bool { return active }
			count := 0
			marker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count++; w.Write([]byte("protected")) })
			check := func(h http.Handler, r *http.Request, allow bool) {
				t.Helper()
				count = 0
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if allow != (w.Code >= 200 && w.Code < 300) || !allow && (count != 0 || strings.Contains(w.Body.String(), "protected")) {
					t.Fatalf("dispatch mismatch, status %d", w.Code)
				}
			}
			jobs := readOnlyUsageDashboard(marker, "jobs", current)
			check(jobs, matrixRequest(method, path, "jobs", nil), role == "FJ")
			check(jobs, matrixRequest(method, path, "fleet", nil), false)
			if role == "F" || role == "FG" || role == "FJ" {
				fleet := readOnlyFleetDashboard(marker, "fleet", current)
				check(fleet, matrixRequest(method, path, "fleet", nil), true)
				check(fleet, matrixRequest(method, path, "jobs", nil), false)
				active = false
				check(fleet, matrixRequest(method, path, "fleet", nil), false)
				return
			}
			if role != "M" && role != "MT" && role != "T" {
				return
			}
			a := controlAccess{operator: tier1writer.LeafFingerprint(operator), writeHash: sha256.Sum256([]byte("Bearer management")), current: current, slots: make(chan struct{}, 1)}
			delegated := false
			switch path {
			case teamPath, teamSearchPath, waitingPath, workflowDetailPath, summaryPath, chargebackPath, controlCapabilitiesPath:
				delegated = true
			case diagnosticPath, deliveryPath, trialPath, predictionPath, workerPath, sizingPath, maintenancePath, upgradePath, retentionPath, recoveryPath, bulkPath, budgetPath, sharingPath, advicePath, documentPath:
			case "/admin/api/v1/fleet-policy", "/admin/api/v1/fleet-policy/receipts/fixture", "/admin/api/v1/incident-action":
				policy := &fleetPolicyHandler{operatorLeaf: a.operator, tokenHash: a.writeHash}
				for _, tc := range []struct {
					token string
					peer  *x509.Certificate
					code  int
				}{{"fleet", operator, 401}, {"management", team, 403}, {"management", operator, 400}} {
					w := httptest.NewRecorder()
					policy.ServeHTTP(w, matrixRequest(method, path, tc.token, tc.peer))
					want := tc.code
					if want == 400 && path == "/admin/api/v1/incident-action" {
						want = 409
					}
					if w.Code != want {
						t.Fatal("policy guard", w.Code)
					}
				}
				return
			default:
				t.Fatal("missing commissioned route")
			}
			protect := func(enabled bool) http.Handler {
				return a.protect(path, enabled && delegated, func(w http.ResponseWriter, r *http.Request, leaf string) {
					if (path == teamSearchPath || path == waitingPath) && leaf == a.operator {
						w.WriteHeader(403)
						return
					}
					marker.ServeHTTP(w, r)
				})
			}
			h := protect(true)
			check(h, matrixRequest(method, path, "management", operator), role != "T")
			check(h, matrixRequest(method, path, "", team), role != "M")
			check(protect(false), matrixRequest(method, path, "", team), false)
			check(h, matrixRequest(method, path, "management", team), false)
			check(h, matrixRequest(method, path, "", expired), false)
			check(h, matrixRequest(method, path, "management", nil), false)
			check(h, matrixRequest(method, path, "fleet", operator), false)
			check(h, matrixRequest(method, path, "", operator), false)
			bad := matrixRequest(method, path, "management", operator)
			bad.Header.Set("Sec-Fetch-Site", "cross-site")
			check(h, bad, false)
			if method == "POST" {
				bad = matrixRequest(method, path, "management", operator)
				bad.Header.Set("Origin", "null")
				check(h, bad, false)
			}
			active = false
			check(h, matrixRequest(method, path, "management", operator), false)
		})
	}
}

func TestOperatorResponseGenerationFence(t *testing.T) {
	for _, wrap := range []func(http.Handler, string, func(context.Context) bool) http.Handler{readOnlyFleetDashboard, readOnlyUsageDashboard} {
		generation := 1
		h := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			generation++
			w.Header().Set("ETag", "private")
			w.Write([]byte("private"))
		}), "read", func(context.Context) bool { return generation == 1 })
		w := httptest.NewRecorder()
		h.ServeHTTP(w, matrixRequest("GET", "/admin/api/v1/ci-health", "read", nil))
		if w.Code != 503 || w.Body.Len() != 0 || w.Header().Get("ETag") != "" {
			t.Fatal("generation changed during projection")
		}
	}
}

func TestOperatorScopedExportWithdrawal(t *testing.T) {
	ctx := t.Context()
	db, id, _, _, _, files, _ := setupActivatedCLIWithPoolLimit(t, newCLITestPKI(t), 0)
	srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: db, IdentityFile: id, ServerTLS: files})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	s := srv.Store()
	reconcileFleetScopeFixture(t, s)
	act, auth, err := s.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := s.ReadFleetScopes(ctx)
	if err != nil || len(scopes.Scopes) == 0 {
		t.Fatal("scope missing")
	}
	repo := scopes.Scopes[0].RepositoryID
	peer := matrixPeer("delegated")
	leaf := tier1writer.LeafFingerprint(peer)
	a := controlAccess{srv: srv, generation: auth.Generation, operator: act.Spec.OperatorClientLeaf, current: func(context.Context) bool { return true }, inputs: func() admission.TeamInputs { return admission.TeamInputs{} }, slots: make(chan struct{}, 1)}
	set := func(op string, grants []admission.TeamGrant) error {
		v, e := s.TeamRead(ctx, a.generation, a.operator, srv.TeamRoutes())
		if e != nil {
			return e
		}
		c := admission.TeamChange{Generation: a.generation, Revision: v.Revision, PolicyRevision: v.PolicyRevision, Operation: strings.Repeat(op, 64), Policy: &admission.TeamPolicy{Version: 1, Grants: grants}}
		c.Review, e = s.TeamChange(ctx, a.operator, c, srv.TeamRoutes())
		if e != nil {
			return e
		}
		_, e = s.TeamChange(ctx, a.operator, c, srv.TeamRoutes())
		return e
	}
	grant := admission.TeamGrant{Leaf: leaf, Role: "developer", Repository: repo, Expires: time.Now().Add(-time.Minute).Unix()}
	if set("a", []admission.TeamGrant{grant}) == nil {
		t.Fatal("accepted expired grant")
	}
	grant.Expires = time.Now().Add(time.Hour).Unix()
	if err = set("b", []admission.TeamGrant{grant}); err != nil {
		t.Fatal(err)
	}
	revoke := false
	projected := 0
	h := a.protect(summaryPath, true, a.repositoryReport(func(r *http.Request, v *admission.TeamView) (any, error) {
		projected++
		if v == nil || v.Scope != "repository/"+repo || v.Policy != nil {
			t.Fatal("unscoped projection")
		}
		for _, pool := range v.Pools {
			allowed := false
			for _, row := range scopes.Scopes {
				if row.RepositoryID == repo && row.PoolID == pool.Pool {
					allowed = true
				}
			}
			if !allowed {
				t.Fatal("foreign pool")
			}
		}
		if revoke {
			if e := set("c", []admission.TeamGrant{}); e != nil {
				t.Fatal(e)
			}
		}
		return "scoped-export", nil
	}))
	for _, want := range []int{200, 403, 403} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, matrixRequest("GET", summaryPath, "", peer))
		if w.Code != want || (want == 200) != strings.Contains(w.Body.String(), "scoped-export") {
			t.Fatal("export disposition", w.Code)
		}
		revoke = true
	}
	if projected != 2 {
		t.Fatal("withdrawn grant reached projection")
	}
}

// Read route declarations separately from the reviewed permissions. A change
// to the live mux must update the matrix even if its docs have not changed.
func checkControlRegistration(t *testing.T, rows map[string]string) {
	t.Helper()
	files, err := filepath.Glob("*_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	constants := map[string]string{}
	declaration := regexp.MustCompile(`const (\w+Path)\s*=\s*"(/admin/api/v1/[^"]+)"`)
	for _, file := range files {
		data, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		for _, m := range declaration.FindAllStringSubmatch(string(data), -1) {
			constants[m[1]] = m[2]
		}
	}
	source, e := os.ReadFile("fleet_dashboard_linux.go")
	if e != nil {
		t.Fatal(e)
	}
	registered := map[string]bool{}
	registrations := regexp.MustCompile(`mux\.HandleFunc\((\w+), access\.protect\((\w+), ([^,]+),`)
	for _, m := range registrations.FindAllStringSubmatch(string(source), -1) {
		path := constants[m[1]]
		if m[1] != m[2] || path == "" || registered[path] {
			t.Fatal("ambiguous control registration", m[1])
		}
		registered[path] = true
		found := false
		for _, method := range []string{"GET", "POST"} {
			role := rows[method+" "+path]
			if role == "" {
				continue
			}
			found = true
			if role == "M" && m[3] != "false" || role == "MT" && m[3] != "true" && m[3] != "d.TeamAccess" || role == "T" && m[3] != "true" || role != "M" && role != "T" && role != "MT" {
				t.Error("unexpected delegation for", path)
			}
		}
		if !found {
			t.Error("missing control classification", path)
		}
	}
	for key, role := range rows {
		_, path, _ := strings.Cut(key, " ")
		if role != "M" && role != "T" && role != "MT" {
			continue
		}
		if !registered[path] && !strings.HasPrefix(path, "/admin/api/v1/fleet-policy") && path != "/admin/api/v1/incident-action" {
			t.Error("missing control registration", key)
		}
	}
}
