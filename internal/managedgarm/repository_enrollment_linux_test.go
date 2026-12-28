//go:build linux

package managedgarm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func enrollmentFixture(t *testing.T) (RepositoryEnrollment, *bootstrapFiles) {
	t.Helper()
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	p := RepositoryEnrollment{
		Boundary: testPassthroughSpec(), Generation: strings.Repeat("2", 64), ControllerID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		AppID: 3, InstallationID: 4, OwnerID: 5, Owner: "example", OwnerType: "User", AppKeyFile: "/root/key", AppPublicKeySHA256: strings.Repeat("3", 64),
		CredentialID: 6, CredentialName: "pilot-app", ForgeEndpoint: "github.com", CredentialUpdatedAt: time.Date(2026, 1, 1, 1, 1, 1, 0, time.UTC),
		Repositories: []EnrollmentRepository{{7, "repo-a"}, {8, "repo-b"}},
	}
	f := &bootstrapFiles{root, uint32(os.Geteuid())}
	seedEnrollmentCredential(t, p, f)
	return p, f
}
func seedEnrollmentCredential(t *testing.T, p RepositoryEnrollment, f *bootstrapFiles) {
	t.Helper()
	attempt := credentialAttemptBinding(p, strings.Repeat("4", 64))
	receipt := CredentialEnrollmentReceipt{attempt.PlanSHA256, attempt.PayloadSHA256, attempt.ControllerID, attempt.Generation, attempt.AppPublicKeySHA256, attempt.AppID, attempt.InstallationID, p.CredentialID, p.CredentialUpdatedAt, true}
	a, b := credentialEnrollmentPaths(p)
	if f.create(a, attempt) != nil || f.create(b, receipt) != nil {
		t.Fatal("fixture credential journal")
	}
}
func enrollmentFixtureStock(t *testing.T, p RepositoryEnrollment, mode string) (enrollmentExchange, *int) {
	t.Helper()
	endpoint := map[string]any{"name": p.ForgeEndpoint, "endpoint_type": "github", "base_url": "https://github.com/", "api_base_url": "https://api.github.com"}
	credential := map[string]any{"id": p.CredentialID, "name": p.CredentialName, "forge_type": "github", "auth-type": "app", "endpoint": endpoint, "updated_at": p.CredentialUpdatedAt}
	rows := map[string]map[string]any{}
	posts := 0
	priorPoolReads := 0
	jsonBytes := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	x := func(ctx context.Context, method, path string, body any, complete bool) ([]byte, error) {
		if method == "POST" {
			posts++
			if path != "/api/v1/repositories" || complete || posts > 2 {
				t.Fatalf("unexpected POST: %s", path)
			}
			var request map[string]any
			if e := json.Unmarshal(jsonBytes(body), &request); e != nil {
				t.Fatal(e)
			}
			if len(request) != 6 || request["owner"] != p.Owner || request["name"] != p.Repositories[posts-1].Name ||
				request["credentials_name"] != p.CredentialName || request["forge_type"] != "github" || request["agent_mode"] != false {
				t.Fatalf("bad body: expected exact stock fields")
			}
			secret, _ := request["webhook_secret"].(string)
			if !digest.MatchString(secret) {
				t.Fatal("missing generated webhook secret")
			}
			if mode == "lost-before" {
				return nil, ErrBoundary
			}
			id := fmt.Sprintf("bbbbbbbb-bbbb-bbbb-bbbb-%012d", posts)
			row := map[string]any{"id": id, "owner": p.Owner, "name": p.Repositories[posts-1].Name, "credentials_name": p.CredentialName, "credentials_id": p.CredentialID, "credentials": credential, "endpoint": endpoint, "agent_mode": false}
			rows[id] = row
			if mode == "lost-after" {
				return nil, ErrBoundary
			}
			if mode == "bad-ack" {
				row["agent_mode"] = true
				return jsonBytes(row), nil
			}
			return jsonBytes(row), nil
		}
		if method != "GET" || body != nil {
			t.Fatal("unexpected call")
		}
		switch path {
		case "/api/v1/controller":
			return jsonBytes(map[string]string{"controller_id": p.ControllerID, "version": "v0.2.2"}), nil
		case "/api/v1/github/credentials/6":
			return jsonBytes(credential), nil
		case "/api/v1/github/credentials":
			if !complete {
				t.Fatal("must prove full credential collection")
			}
			return jsonBytes([]any{credential}), nil
		case "/api/v1/pools", "/api/v1/instances", "/api/v1/scalesets":
			if !complete {
				t.Fatal("must prove full global capacity collections")
			}
			if (mode == "global-drift" && posts >= 1) || mode == "global-nonempty" {
				return []byte(`[{"id":"unexpected"}]`), nil
			}
			return []byte("[]"), nil
		case "/api/v1/repositories":
			if !complete {
				t.Fatal("must prove full collection")
			}
			list := []any{}
			for _, r := range rows {
				list = append(list, r)
			}
			if mode == "extra-repo" {
				list = append(list, map[string]any{"id": "foreign"})
			}
			return jsonBytes(list), nil
		}
		if strings.HasSuffix(path, "/pools") || strings.HasSuffix(path, "/instances") || strings.HasSuffix(path, "/scalesets") {
			if !complete {
				t.Fatal("incomplete collection")
			}
			if strings.HasSuffix(path, "/pools") && strings.Contains(path, "000000000001") {
				priorPoolReads++
			}
			if mode == "nonempty" || (mode == "prior-drift" && priorPoolReads >= 3) {
				return []byte(`[{"id":"unexpected"}]`), nil
			}
			return []byte("[]"), nil
		}
		row, ok := rows[strings.TrimPrefix(path, "/api/v1/repositories/")]
		if !ok || mode == "bad-readback" {
			return nil, ErrBoundary
		}
		return jsonBytes(row), nil
	}
	return x, &posts
}
func TestReviewedNativeEnrollmentAtMostOnce(t *testing.T) {
	p, f := enrollmentFixture(t)
	proof := func(context.Context, RepositoryEnrollment) error { return nil }
	x, posts := enrollmentFixtureStock(t, p, "")
	for i := 0; i < 2; i++ {
		rows, e := enrollRepositories(context.Background(), f, p, x, proof)
		if e != nil || len(rows) != 2 || *posts != 2 || rows[0].GitHubRepositoryID != 7 || rows[1].GitHubRepositoryID != 8 || rows[0].UUID == rows[1].UUID {
			t.Fatal("expected two exact original receipts, without replay", e, *posts)
		}
	}
}
func TestReviewedNativeEnrollmentHolds(t *testing.T) {
	for _, mode := range []string{"lost-before", "lost-after", "bad-ack", "bad-readback", "nonempty", "extra-repo", "global-drift", "global-nonempty", "prior-drift"} {
		t.Run(mode, func(t *testing.T) {
			p, f := enrollmentFixture(t)
			x, posts := enrollmentFixtureStock(t, p, mode)
			proof := func(context.Context, RepositoryEnrollment) error { return nil }
			for i := 0; i < 2; i++ {
				if _, e := enrollRepositories(context.Background(), f, p, x, proof); e == nil {
					t.Fatal("invalid evidence accepted")
				}
			}
			expected := 1
			if mode == "extra-repo" || mode == "global-nonempty" {
				expected = 0
			}
			if *posts != expected {
				t.Fatalf("unexpected duplicate write: %d", *posts)
			}
			if mode == "bad-ack" {
				_, path := enrollmentPaths(p, p.Repositories[0])
				var receipt EnrollmentReceipt
				if e := f.read(path, &receipt); e != nil || receipt.PostValidated || !stockUUID(receipt.UUID) {
					t.Fatal("must preserve unverified original UUID but hold")
				}
			}
		})
	}
}
func TestReviewedNativeEnrollmentRejectsBadPlanAndProof(t *testing.T) {
	for _, change := range []func(*RepositoryEnrollment){
		func(p *RepositoryEnrollment) {
			p.Repositories = append(p.Repositories, EnrollmentRepository{9, "extra"})
		},
		func(p *RepositoryEnrollment) { p.Repositories[0].ID = 0 },
		func(p *RepositoryEnrollment) { p.Repositories[1].ID = p.Repositories[0].ID },
		func(p *RepositoryEnrollment) { p.Repositories[1].Name = "Repo-A" },
		func(p *RepositoryEnrollment) { p.AppID = 0 },
		func(p *RepositoryEnrollment) { p.Boundary.RequireUnpublishedIngress = false },
		func(p *RepositoryEnrollment) { p.Generation = "unknown" },
	} {
		p, f := enrollmentFixture(t)
		change(&p)
		x := func(context.Context, string, string, any, bool) ([]byte, error) {
			t.Fatal("bad plan hit native endpoint")
			return nil, ErrBoundary
		}
		if _, e := enrollRepositories(context.Background(), f, p, x, func(context.Context, RepositoryEnrollment) error { return nil }); e == nil {
			t.Fatal("accepted bad plan")
		}
	}
	p, f := enrollmentFixture(t)
	x := func(context.Context, string, string, any, bool) ([]byte, error) {
		t.Fatal("unproved App scope hit native endpoint")
		return nil, ErrBoundary
	}
	if _, e := enrollRepositories(context.Background(), f, p, x, func(context.Context, RepositoryEnrollment) error { return ErrBoundary }); e == nil {
		t.Fatal("accepted unproved installation")
	}
}
func TestReviewedAppScopeExactTwoRepositories(t *testing.T) {
	p, _ := enrollmentFixture(t)
	for _, mode := range []string{"", "extra", "wrong-id", "wrong-owner", "suspended", "all", "write-token", "archived", "wrong-app"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			x := func(ctx context.Context, method, path, token string, body []byte, status int) ([]byte, error) {
				calls++
				m := map[string]any{}
				switch calls {
				case 1:
					if method != http.MethodGet || path != "/app/installations/4" || token != "jwt" {
						t.Fatal("wrong installation pin")
					}
					m = map[string]any{"id": 4, "app_id": 3, "target_id": 5, "target_type": "User", "repository_selection": "selected", "suspended_at": nil, "account": map[string]any{"id": 5, "login": "example"}, "permissions": map[string]string{"metadata": "read", "actions": "write"}}
					if mode == "suspended" {
						m["suspended_at"] = "2026-01-01"
					}
					if mode == "all" {
						m["repository_selection"] = "all"
					}
					if mode == "wrong-app" {
						m["app_id"] = 99
					}
				case 2:
					if method != http.MethodPost || path != "/app/installations/4/access_tokens" || string(body) != `{"permissions":{"metadata":"read"}}` || token != "jwt" {
						t.Fatal("not metadata-only whole installation token")
					}
					m = map[string]any{"token": strings.Repeat("t", 40), "repository_selection": "selected", "expires_at": time.Now().Add(59 * time.Minute), "permissions": map[string]string{"metadata": "read"}}
					if mode == "write-token" {
						m["permissions"] = map[string]string{"metadata": "read", "actions": "write"}
					}
				case 3:
					if method != http.MethodGet || path != "/installation/repositories?per_page=100&page=1" || token != strings.Repeat("t", 40) {
						t.Fatal("wrong repo collection")
					}
					repos := []map[string]any{}
					for _, r := range p.Repositories {
						repos = append(repos, map[string]any{"id": r.ID, "name": r.Name, "full_name": p.Owner + "/" + r.Name, "owner": map[string]any{"id": 5, "login": "example"}, "private": true, "archived": false, "disabled": false})
					}
					if mode == "wrong-id" {
						repos[0]["id"] = 99
					}
					if mode == "wrong-owner" {
						repos[0]["owner"] = map[string]any{"id": 99, "login": "example"}
					}
					if mode == "archived" {
						repos[0]["archived"] = true
					}
					m = map[string]any{"total_count": 2, "repositories": repos}
					if mode == "extra" {
						m["total_count"] = 3
					}
				default:
					t.Fatal("unexpected additional call")
				}
				return json.Marshal(m)
			}
			e := verifyEnrollmentAppScope(context.Background(), p, "jwt", x)
			if (e == nil) != (mode == "") {
				t.Fatal("incorrect scope outcome", e)
			}
		})
	}
}
