package managedgarm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestPilotPools(t *testing.T) {
	for _, mode := range []string{"success", "lost-before", "no-receipt", "lost-create", "lost-enable", "foreign", "wrong-tag", "drift", "instances", "changed-plan", "duplicate-provider", "bad-enable", "missing-ack", "template-missing-second", "template-wrong-id", "template-wrong-os", "template-wrong-forge", "template-empty-data", "template-invalid-data", "template-null-data", "template-duplicate-id"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			e, f := enrollmentFixture(t)
			base, _ := enrollmentFixtureStock(t, e, "")
			proof := func(context.Context, RepositoryEnrollment) error { return nil }
			repos, err := enrollRepositories(ctx, f, e, base, proof)
			if err != nil {
				t.Fatal(err)
			}
			p := PoolEnrollment{e, []ReviewedPool{{8, "host-a", "image", "small", 1}, {7, "host-b", "image", "small", 2}}}
			if mode == "duplicate-provider" {
				p.Pools[1].ProviderName = "host-a"
			}
			if mode == "no-receipt" {
				_, name := enrollmentPaths(e, e.Repositories[0])
				if f.root.Remove(name) != nil {
					t.Fatal("remove")
				}
			}
			rows := []map[string]any{}
			writes := 0
			templateReads := 0
			encode := func(v any) ([]byte, error) { return json.Marshal(v) }
			x := func(ctx context.Context, m, path string, body any, collection bool) ([]byte, error) {
				if m == "GET" {
					switch path {
					case "/api/v1/templates/1", "/api/v1/templates/2":
						templateReads++
						id := 1
						if path == "/api/v1/templates/2" {
							id = 2
							switch mode {
							case "template-missing-second":
								return nil, ErrBoundary
							case "template-wrong-id":
								return []byte(`{"id":1,"name":"github_linux","os_type":"linux","forge_type":"github","data":"dGVtcGxhdGU="}`), nil
							case "template-wrong-os":
								return []byte(`{"id":2,"os_type":"windows","forge_type":"github","data":"dGVtcGxhdGU="}`), nil
							case "template-wrong-forge":
								return []byte(`{"id":2,"os_type":"linux","forge_type":"gitea","data":"dGVtcGxhdGU="}`), nil
							case "template-empty-data":
								return []byte(`{"id":2,"os_type":"linux","forge_type":"github","data":""}`), nil
							case "template-invalid-data":
								return []byte(`{"id":2,"os_type":"linux","forge_type":"github","data":"not-base64!"}`), nil
							case "template-null-data":
								return []byte(`{"id":2,"os_type":"linux","forge_type":"github","data":null}`), nil
							case "template-duplicate-id":
								return []byte(`{"id":3,"id":2,"os_type":"linux","forge_type":"github","data":"dGVtcGxhdGU="}`), nil
							}
						}
						return []byte(fmt.Sprintf(`{"id":%d,"name":"github_linux","os_type":"linux","forge_type":"github","data":"dGVtcGxhdGU="}`, id)), nil
					case "/api/v1/providers":
						return []byte(`[{"name":"host-a","type":"external"},{"name":"host-b","type":"external"}]`), nil
					case "/api/v1/pools":
						if mode == "foreign" {
							return []byte(`[{}]`), nil
						}
						return encode(rows)
					case "/api/v1/instances":
						if mode == "instances" && len(rows) == 2 {
							return []byte(`[{}]`), nil
						}
					}
					for _, row := range rows {
						if path == "/api/v1/pools/"+row["id"].(string) {
							if mode == "drift" {
								return []byte("{}"), nil
							}
							return encode(row)
						}
						if path == "/api/v1/repositories/"+row["repo_id"].(string)+"/pools" {
							return encode([]any{row})
						}
					}
					return base(ctx, m, path, body, collection)
				}
				writes++
				raw, _ := json.Marshal(body)
				if m == "POST" && len(rows) < 2 {
					if mode == "lost-before" {
						return nil, ErrBoundary
					}
					i := len(rows)
					repo := repos[1-i].UUID
					var row map[string]any
					if path != "/api/v1/repositories/"+repo+"/pools" || json.Unmarshal(raw, &row) != nil || row["provider_name"] != p.Pools[i].ProviderName || row["max_runners"] != float64(1) || row["min_idle_runners"] != float64(0) || row["enabled"] != false || len(row["tags"].([]any)) != 1 || row["tags"].([]any)[0] != "garm-qual-pair-"+string("ab"[i]) {
						t.Fatal("bad create", path, string(raw))
					}
					row["id"] = fmt.Sprintf("cccccccc-cccc-cccc-cccc-%012d", i+1)
					row["repo_id"] = repo
					tag := row["tags"].([]any)[0]
					if mode == "wrong-tag" {
						tag = "other"
					}
					row["tags"] = []any{map[string]any{"name": tag}}
					delete(row, "enabled")
					delete(row, "min_idle_runners")
					rows = append(rows, row)
					if mode == "lost-create" {
						return nil, ErrBoundary
					}
					return encode(row)
				}
				if m != "PUT" || string(raw) != `{"enabled":true}` || writes > 4 || writes < 3 {
					t.Fatal("unexpected mutation")
				}
				row := rows[writes-3]
				if path != "/api/v1/pools/"+row["id"].(string) {
					t.Fatal(path)
				}
				row["enabled"] = true
				if mode == "lost-enable" {
					return nil, ErrBoundary
				}
				if mode == "bad-enable" {
					row["max_runners"] = 2
				}
				return encode(row)
			}
			if _, err := p.run(ctx, f, x, proof, true); err == nil || writes != 0 {
				t.Fatal("premature activation")
			}
			ids, err := p.run(ctx, f, x, proof, false)
			if strings.HasPrefix(mode, "template-") {
				var marker poolPair
				if err == nil || writes != 0 || templateReads != 2 || !errors.Is(f.read("native-pools-disabled-attempt.json", &marker), os.ErrNotExist) {
					t.Fatal("invalid template consumed attempt or caused mutation", err, writes, templateReads)
				}
				// Correcting a read-only preflight failure remains safe, unlike
				// a lost POST receipt. Both selections are checked again.
				mode = "success"
				if _, err := p.run(ctx, f, x, proof, false); err != nil || writes != 2 || templateReads != 4 {
					t.Fatal("safe preflight correction did not proceed", err, writes, templateReads)
				}
				return
			}

			want := map[string]int{"lost-before": 1, "no-receipt": 0, "duplicate-provider": 0, "foreign": 0, "wrong-tag": 1, "drift": 1, "lost-create": 1, "instances": 2}
			if n, held := want[mode]; held {
				if err == nil || writes != n {
					t.Fatal(err, writes)
				}
				if _, err = p.run(ctx, f, x, proof, false); err == nil || writes != n {
					t.Fatal("retried create")
				}
				if _, err = p.run(ctx, f, x, proof, true); err == nil || writes != n {
					t.Fatal("enabled incomplete pair")
				}
				return
			}
			if err != nil || writes != 2 || templateReads != 2 || !strings.HasSuffix(ids[1], "2") {
				t.Fatal(err, writes)
			}
			if mode == "changed-plan" {
				p.Pools[1].Image = "different"
			}
			if mode == "missing-ack" {
				if f.root.Remove("native-pools-disabled-1-ack.json") != nil {
					t.Fatal("remove")
				}
			}
			got, err := p.run(ctx, f, x, proof, true)
			if mode == "success" {
				if err != nil || got != ids || writes != 4 {
					t.Fatal(err, writes)
				}
			} else if err == nil || writes != map[string]int{"changed-plan": 2, "missing-ack": 2, "lost-enable": 3, "bad-enable": 3}[mode] {
				t.Fatal(err, writes)
			}
			n := writes
			if _, err = p.run(ctx, f, x, proof, true); err == nil || writes != n {
				t.Fatal("retried activation")
			}
		})
	}
}
