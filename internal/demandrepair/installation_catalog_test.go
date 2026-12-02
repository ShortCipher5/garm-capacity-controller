package demandrepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInstallationCatalogPinsTokenBoundsPagesAndFiltersPrivateData(t *testing.T) {
	var calls, loads int
	fault := ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/installation/repositories" || r.URL.Query().Get("per_page") != "100" || r.Header.Get("Authorization") != "Bearer mock-installation" {
			t.Error("unexpected request")
			return
		}
		rows := []map[string]any{}
		total := 101
		start, end := 1, 100
		if r.URL.Query().Get("page") == "2" {
			start, end = 101, 101
			if fault == "shrink" {
				total = 100
			}
			if fault == "duplicate" {
				start, end = 1, 1
			}
		}
		for i := start; i <= end; i++ {
			name := fmt.Sprintf("repo-%d", i)
			rows = append(rows, map[string]any{"id": i, "owner": map[string]any{"login": "owner"}, "name": name, "full_name": "owner/" + name, "private": true})
		}
		if fault == "oversized" {
			total = 1001
		}
		if fault == "short" {
			rows = rows[:1]
		}
		json.NewEncoder(w).Encode(map[string]any{"total_count": total, "repositories": rows})
	}))
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	ids := []int64{101, 3}
	c, e := NewInstallationCatalog(s.URL, "example.invalid", "private", func(context.Context, string) (string, error) { loads++; return "mock-installation", nil }, &tls.Config{RootCAs: roots}, ids)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ids[0] = 99
	rows, e := c.List(context.Background())
	if e != nil || len(rows) != 2 || rows[0].ID != 3 || rows[1].ID != 101 || calls != 2 || loads != 1 {
		t.Fatal(rows, e, calls, loads)
	}
	for _, failure := range []string{"short", "shrink", "duplicate", "oversized"} {
		fault = failure
		if rows, e := c.List(context.Background()); e == nil || rows != nil {
			t.Fatal(fault, rows, e)
		}
	}
}

func TestOwnerInstallationCatalogFollowsRepositoryRenameButNotTransfer(t *testing.T) {
	login, name, ownerID := "demo", ".github", int64(99)
	calls := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "repositories": []any{map[string]any{"id": 23, "owner": map[string]any{"login": login, "id": ownerID}, "name": name, "full_name": login + "/" + name}}})
	}))
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	c, e := NewOwnerInstallationCatalog(s.URL, "example.invalid", "installation", func(context.Context, string) (string, error) { return "mock", nil }, &tls.Config{RootCAs: roots}, []int64{99})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	rows, e := c.List(context.Background())
	if e != nil || len(rows) != 1 || rows[0].ID != 23 {
		t.Fatal(rows, e)
	}
	name = "renamed"
	rows, e = c.List(context.Background())
	if e != nil || len(rows) != 1 || rows[0].Name != "renamed" || rows[0].ID != 23 {
		t.Fatal(rows, e)
	}
	ownerID = 103
	rows, e = c.List(context.Background())
	if e != nil || len(rows) != 0 || calls != 3 {
		t.Fatal(rows, e)
	}
}

func TestCatalogRepositoryNamesAreSinglePathSegments(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{".github", true}, {".github-private", true}, {"_build", true}, {"-ci", true},
		{"", false}, {".", false}, {"..", false}, {"x/y", false}, {"%2e", false}, {"a?b", false},
	} {
		if got := validCatalogRepositoryName(tc.name); got != tc.want {
			t.Errorf("validCatalogRepositoryName(%q) = %t; want %t", tc.name, got, tc.want)
		}
	}
}

func TestReviewInstallationRepositoryUsesOneCredentialAndRechecksIdentity(t *testing.T) {
	for _, fault := range []string{"", "archived", "disabled", "transferred during review", "reused slug", "renamed during review", "metadata omitted", "grant withdrawn", "unauthorized owner", "metadata unavailable", "dot repository"} {
		t.Run(fault, func(t *testing.T) {
			var loads, lists, details int
			const repoID int64 = 9007199254740993
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer snapshot-1" {
					t.Error("unexpected method/credential")
					return
				}
				row := map[string]any{"id": repoID, "owner": map[string]any{"login": "demo", "id": 42}, "name": "renamed", "full_name": "demo/renamed"}
				if fault == "unauthorized owner" {
					row["owner"] = map[string]any{"login": "demo", "id": 43}
				}
				if fault == "dot repository" {
					row["name"], row["full_name"] = ".github", "demo/.github"
				}
				switch r.URL.Path {
				case "/installation/repositories":
					lists++
					var rows []any = []any{row}
					if fault == "grant withdrawn" {
						rows = []any{}
					}
					json.NewEncoder(w).Encode(map[string]any{"total_count": len(rows), "repositories": rows})
				case "/repos/demo/renamed", "/repos/demo/.github":
					if (r.URL.Path == "/repos/demo/.github") != (fault == "dot repository") {
						t.Error("incorrect repository metadata route")
					}
					details++
					row["archived"] = fault == "archived"
					row["disabled"] = fault == "disabled"
					switch fault {
					case "transferred during review":
						row["owner"] = map[string]any{"login": "demo", "id": 43}
					case "reused slug":
						row["id"] = repoID + 1
					case "renamed during review":
						row["name"] = "another"
						row["full_name"] = "demo/another"
					case "metadata omitted":
						delete(row, "archived")
					case "metadata unavailable":
						w.WriteHeader(403)
						return
					}
					json.NewEncoder(w).Encode(row)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer s.Close()
			roots := x509.NewCertPool()
			roots.AddCert(s.Certificate())
			c, e := NewOwnerInstallationCatalog(s.URL, "example.invalid", "installation", func(context.Context, string) (string, error) { loads++; return fmt.Sprintf("snapshot-%d", loads), nil }, &tls.Config{RootCAs: roots}, []int64{42})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			got, e := c.Review(context.Background(), repoID)
			success := fault == "" || fault == "archived" || fault == "disabled" || fault == "dot repository"
			if (e == nil) != success || loads != 1 || lists != 1 {
				t.Fatalf("review=%+v err=%v loads=%d lists=%d", got, e, loads, lists)
			}
			if success && (got.Repository.ID != repoID || got.Repository.OwnerID != 42 || got.Archived != (fault == "archived") || got.Disabled != (fault == "disabled")) {
				t.Fatal(got)
			}
			wantDetails := 1
			if fault == "grant withdrawn" || fault == "unauthorized owner" {
				wantDetails = 0
			}
			if details != wantDetails {
				t.Fatal("unexpected repository detail request", details)
			}
		})
	}
}
