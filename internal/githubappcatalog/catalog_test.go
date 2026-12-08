package githubappcatalog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func catalogFixtureRow(id int, ownerID int, login, name string) string {
	return fmt.Sprintf(`{"id":%d,"name":%q,"full_name":%q,"owner":{"id":%d,"login":%q}}`, id, name, login+"/"+name, ownerID, login)
}

func catalogFixturePage(total int, rows ...string) string {
	return fmt.Sprintf(`{"total_count":%d,"repositories":[%s]}`, total, strings.Join(rows, ","))
}

func catalogFixtureMeta(row string) string {
	return strings.TrimSuffix(row, "}") + `,"archived":false,"disabled":true,"temp_clone_token":"synthetic-private-body-marker"}`
}

func catalogFixtureFirstPage() []string {
	var first []string
	for n := 0; n < 100; n++ {
		id := 200 - n
		first = append(first, catalogFixtureRow(id, 926, "scope", "repo-"+strconv.Itoa(id)))
	}
	return first
}

func catalogFixtureLink(targetPage int, relation string) string {
	return fmt.Sprintf(`<https://api.github.com/installation/repositories?per_page=100&page=%d>; rel="%s"`, targetPage, relation)
}

func TestCatalogListAndReviewSameExactSnapshotAcrossPages(t *testing.T) {
	key := testKey(t)
	row := catalogFixtureRow(5, 926, "scope", "repo-five")
	first := catalogFixtureFirstPage()
	snapshot, pages, details := 0, 0, 0
	i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != officialHost || req.Header.Get("X-GitHub-Api-Version") != apiVersion {
			t.Fatal("unexpected transport boundary")
		}
		auth := req.Header.Get("Authorization")
		switch req.URL.Path {
		case "/app/installations/42":
			verifyFixtureJWT(t, auth, &key.PublicKey)
			return fixtureResponse(http.StatusOK, validInstallation), nil
		case "/app/installations/42/access_tokens":
			verifyFixtureJWT(t, auth, &key.PublicKey)
			snapshot++
			return fixtureResponse(http.StatusCreated, strings.Replace(fixtureToken(time.Unix(testEpoch, 0).Add(time.Hour)),
				testBearer, testBearer+"-"+strconv.Itoa(snapshot), 1)), nil
		case "/installation/repositories":
			if req.Method != http.MethodGet || auth != "Bearer "+testBearer+"-"+strconv.Itoa(snapshot) ||
				req.URL.Query().Get("per_page") != "100" {
				t.Fatal("missing exact same operation credential or bounded route")
			}
			pages++
			switch req.URL.Query().Get("page") {
			case "1":
				res := fixtureResponse(http.StatusOK, catalogFixturePage(101, first...))
				res.Header.Set("Link", catalogFixtureLink(2, "next")+", "+catalogFixtureLink(2, "last"))
				return res, nil
			case "2":
				res := fixtureResponse(http.StatusOK, catalogFixturePage(101, row))
				res.Header.Add("Link", catalogFixtureLink(1, "prev"))
				res.Header.Add("Link", catalogFixtureLink(1, "first"))
				return res, nil
			}
			t.Fatal("read unexpected page")
		case "/repos/scope/repo-five":
			if req.Method != http.MethodGet || auth != "Bearer "+testBearer+"-"+strconv.Itoa(snapshot) || snapshot != 2 || pages != 4 {
				t.Fatal("detail is not from a fresh, fully observed installation snapshot")
			}
			details++
			return fixtureResponse(http.StatusOK, catalogFixtureMeta(row)), nil
		}
		t.Fatal("unexpected route")
		return nil, ErrUnavailable
	})
	list, err := i.List(context.Background())
	if err != nil || len(list) != 101 || list[0].ID != 5 || list[0].OwnerID != 926 || list[100].ID != 200 || snapshot != 1 || pages != 2 || details != 0 {
		t.Fatal("wrong complete sorted listing, pages, or credential rotation")
	}
	reviewed, err := i.Review(context.Background(), 5)
	if err != nil || reviewed.Repository != list[0] || reviewed.Archived || !reviewed.Disabled || snapshot != 2 || pages != 4 || details != 1 {
		t.Fatal("wrong exact candidate review")
	}
	raw, err := json.Marshal(reviewed)
	if err != nil || strings.Contains(string(raw), "synthetic") || strings.Contains(string(raw), "token") {
		t.Fatal("credential or raw detail reached result")
	}
}

func TestCatalogReviewRefusesUnprovenMembershipAndIdentity(t *testing.T) {
	key := testKey(t)
	row := catalogFixtureRow(5, 926, "scope", "repo-five")
	good := catalogFixturePage(1, row)
	meta := catalogFixtureMeta(row)
	for _, tc := range []struct {
		name, list, detail string
		wantDetail         bool
	}{
		{"not an installation member", catalogFixturePage(1, catalogFixtureRow(6, 926, "scope", "repo-six")), meta, false},
		{"different owner before detail", catalogFixturePage(1, catalogFixtureRow(5, 927, "scope", "repo-five")), meta, false},
		{"too many rows", catalogFixturePage(1001, row), meta, false},
		{"incomplete count", catalogFixturePage(2, row), meta, false},
		{"null list", `{"total_count":0,"repositories":null}`, meta, false},
		{"duplicate ID", catalogFixturePage(2, row, catalogFixtureRow(5, 926, "scope", "other")), meta, false},
		{"duplicate case folded slug", catalogFixturePage(2, row, catalogFixtureRow(7, 926, "scope", "REPO-FIVE")), meta, false},
		{"changing owner login", catalogFixturePage(2, row, catalogFixtureRow(7, 926, "renamed-owner", "other")), meta, false},
		{"different numeric detail ID", good, catalogFixtureMeta(catalogFixtureRow(6, 926, "scope", "repo-five")), true},
		{"transferred detail", good, catalogFixtureMeta(catalogFixtureRow(5, 927, "scope", "repo-five")), true},
		{"renamed detail", good, catalogFixtureMeta(catalogFixtureRow(5, 926, "scope", "renamed")), true},
		{"absent numeric owner", good, strings.Replace(meta, `"id":926,`, "", 1), true},
		{"missing archived result", good, strings.Replace(meta, `"archived":false,`, "", 1), true},
		{"null disabled result", good, strings.Replace(meta, `"disabled":true`, `"disabled":null`, 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detail := false
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/app/installations/42":
					return fixtureResponse(http.StatusOK, validInstallation), nil
				case "/app/installations/42/access_tokens":
					return fixtureResponse(http.StatusCreated, fixtureToken(time.Unix(testEpoch, 0).Add(time.Hour))), nil
				case "/installation/repositories":
					return fixtureResponse(http.StatusOK, tc.list), nil
				case "/repos/scope/repo-five":
					detail = true
					return fixtureResponse(http.StatusOK, tc.detail), nil
				default:
					t.Fatal("unanticipated route")
					return nil, ErrUnavailable
				}
			})
			if result, err := i.Review(context.Background(), 5); err != ErrUnavailable || result != (RepositoryReview{}) || detail != tc.wantDetail {
				t.Fatal("unproven membership or mismatched detail became observable")
			}
		})
	}
}

func TestCatalogRefusesContradictoryPagination(t *testing.T) {
	key := testKey(t)
	first := catalogFixtureFirstPage()
	row := catalogFixtureRow(5, 926, "scope", "repo-five")
	next := catalogFixtureLink(2, "next")
	for _, tc := range []struct {
		name                      string
		total, wantReads          int
		firstLinks, terminalLinks []string
	}{
		{"nonterminal missing next", 101, 1, nil, nil},
		{"nonterminal empty Link", 101, 1, []string{""}, nil},
		{"malformed Link", 101, 1, []string{`something; rel="next"`}, nil},
		{"noncanonical path", 101, 1, []string{strings.Replace(next, "/installation/repositories", "/user/repos", 1)}, nil},
		{"foreign origin", 101, 1, []string{strings.Replace(next, "api.github.com", "elsewhere.invalid", 1)}, nil},
		{"wrong destination page", 101, 1, []string{catalogFixtureLink(3, "next")}, nil},
		{"wrong page size", 101, 1, []string{strings.Replace(next, "per_page=100", "per_page=99", 1)}, nil},
		{"duplicate next", 101, 1, []string{next, next}, nil},
		{"contradictory last", 101, 1, []string{next + ", " + catalogFixtureLink(3, "last")}, nil},
		{"oversized Link", 101, 1, []string{next + strings.Repeat(" ", maxCatalogLinkBytes)}, nil},
		{"empty page advertises next", 0, 1, []string{next}, nil},
		{"single terminal page advertises next", 1, 1, []string{next}, nil},
		{"final page advertises next", 101, 2, []string{next}, []string{catalogFixtureLink(3, "next")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != officialHost {
					t.Fatal("followed untrusted Link as a destination")
				}
				switch req.URL.Path {
				case "/app/installations/42":
					return fixtureResponse(http.StatusOK, validInstallation), nil
				case "/app/installations/42/access_tokens":
					return fixtureResponse(http.StatusCreated, fixtureToken(time.Unix(testEpoch, 0).Add(time.Hour))), nil
				case "/installation/repositories":
					reads++
					if reads > tc.wantReads || req.URL.Query().Get("page") != strconv.Itoa(reads) {
						t.Fatal("issued a request not selected by a consistent listing")
					}
					rows, links := []string{row}, tc.terminalLinks
					if reads == 1 {
						links = tc.firstLinks
						switch tc.total {
						case 0:
							rows = nil
						case 101:
							rows = first
						}
					}
					res := fixtureResponse(http.StatusOK, catalogFixturePage(tc.total, rows...))
					for _, link := range links {
						res.Header.Add("Link", link)
					}
					return res, nil
				default:
					t.Fatal("called details from an incomplete listing")
					return nil, ErrUnavailable
				}
			})
			if result, err := i.Review(context.Background(), 5); err != ErrUnavailable || result != (RepositoryReview{}) || reads != tc.wantReads {
				t.Fatal("contradictory pagination became complete or leaked details")
			}
		})
	}
}

func TestCatalogWithholdsExpiredCanceledOrRateLimitedEvidence(t *testing.T) {
	key := testKey(t)
	row := catalogFixtureRow(5, 926, "scope", "repo-five")
	for _, test := range []string{"expired during listing", "expired during detail", "clock regressed", "canceled", "rate limited", "redirect refused"} {
		t.Run(test, func(t *testing.T) {
			now := time.Unix(testEpoch, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			detail := 0
			i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != officialHost {
					t.Fatal("followed a foreign redirect")
				}
				switch req.URL.Path {
				case "/app/installations/42":
					return fixtureResponse(http.StatusOK, validInstallation), nil
				case "/app/installations/42/access_tokens":
					return fixtureResponse(http.StatusCreated, fixtureToken(now.Add(time.Hour))), nil
				case "/installation/repositories":
					res := fixtureResponse(http.StatusOK, catalogFixturePage(1, row))
					switch test {
					case "expired during listing":
						now = now.Add(time.Hour)
					case "clock regressed":
						now = now.Add(-time.Second)
					case "canceled":
						cancel()
					case "rate limited":
						res.Header.Set("X-RateLimit-Remaining", "0")
					case "redirect refused":
						res.StatusCode = http.StatusFound
						res.Header.Set("Location", "https://elsewhere.invalid/again")
					}
					return res, nil
				case "/repos/scope/repo-five":
					detail++
					now = now.Add(time.Hour)
					return fixtureResponse(http.StatusOK, catalogFixtureMeta(row)), nil
				}
				t.Fatal("unexpected transport request")
				return nil, ErrUnavailable
			})
			i.now = func() time.Time { return now }
			wantDetail := 0
			if test == "expired during detail" {
				wantDetail = 1
			}
			if result, err := i.Review(ctx, 5); err != ErrUnavailable || result != (RepositoryReview{}) || detail != wantDetail {
				t.Fatal("invalid evidence was not withheld")
			}
		})
	}
}

func TestCatalogDoesNotOverlapIssuanceWhileReading(t *testing.T) {
	key := testKey(t)
	started, release := make(chan struct{}), make(chan struct{})
	i := fixtureIssuer(t, key, func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/app/installations/42":
			return fixtureResponse(http.StatusOK, validInstallation), nil
		case "/app/installations/42/access_tokens":
			return fixtureResponse(http.StatusCreated, fixtureToken(time.Unix(testEpoch, 0).Add(time.Hour))), nil
		case "/installation/repositories":
			close(started)
			select {
			case <-release:
				return fixtureResponse(http.StatusOK, catalogFixturePage(0)), nil
			case <-req.Context().Done():
				return nil, ErrUnavailable
			}
		}
		return nil, ErrUnavailable
	})
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		rows, err := i.List(ctx)
		if rows == nil || len(rows) != 0 {
			done <- ErrUnavailable
			return
		}
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("fixture did not reach read")
	}
	snapshot, err := i.Mint(ctx)
	close(release)
	if snapshot != nil || err != ErrUnavailable {
		t.Fatal("a second issuance overlapped the existing catalog read")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("trusted empty listing failed")
		}
	case <-ctx.Done():
		t.Fatal("first read did not complete")
	}
}
