package adminview

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Keep the operator guide, OpenAPI alternatives and the default handler's
// negative authorization cases in lockstep. Feature-specific positive tests
// use their own commissioned fixtures.
func TestOperatorRouteMatrix(t *testing.T) {
	guide, err := os.ReadFile("../../docs/operator-api.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	for _, line := range strings.Split(string(guide), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 3 || !(strings.HasPrefix(fields[1], "GET ") || strings.HasPrefix(fields[1], "POST ") || strings.HasPrefix(fields[1], "PUT ") || strings.HasPrefix(fields[1], "DELETE ")) {
			continue
		}
		method, path, _ := strings.Cut(fields[1], " ")
		key := method + " /admin/api/v1/" + strings.Trim(path, "\x60")
		if _, dup := rows[key]; dup {
			t.Fatal("duplicate operation", key)
		}
		rows[key] = fields[2]
	}
	type requirement map[string][]string
	roles := map[string][]requirement{
		"M": {{"Client": {}, "Management": {}}}, "MT": {{"Client": {}, "Management": {}}, {"Client": {}}}, "T": {{"Client": {}}}, "P": {{"Probe": {}}}, "W": {{"GatewayWrite": {}}},
	}
	for _, r := range []string{"F", "FG", "FJ", "G"} {
		roles[r] = []requirement{{"Read": {}}}
	}
	for _, r := range []string{"Bootstrap", "TargetRegistry", "Inventory", "Preparation", "Rotation", "FirstBoot", "NativePlanning", "Setup", "Assets"} {
		roles["S"+r] = []requirement{{r: {}}}
	}
	raw, err := os.ReadFile("../../docs/operator-v1.openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Tags     []string
			Security []requirement
		}
	}
	if err = json.Unmarshal(raw, &spec); err != nil || len(spec.Paths) == 0 {
		t.Fatal("missing operator contract", err)
	}
	h, s, reader := fixture(t)
	baseline(t, s, nil)
	before, err := s.ReadSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	for path, methods := range spec.Paths {
		for method, op := range methods {
			method = strings.ToUpper(method)
			key := method + " " + path
			role := rows[key]
			delete(rows, key)
			want, known := roles[role]
			if !known || !reflect.DeepEqual(op.Tags, []string{role}) || !reflect.DeepEqual(op.Security, want) {
				t.Errorf("unclassified or mismatched role for %s (%s)", key, role)
				continue
			}
			target := param.ReplaceAllString(path, "fixture")
			for _, credential := range []string{"", reader} {
				if credential != "" && role != "MT" && role != "M" && role != "W" && role != "T" && role != "P" && !strings.HasPrefix(role, "S") {
					continue
				}
				if w := request(t, h, method, target, credential); w.Code < 400 {
					t.Errorf("unexpected default access to %s (%d)", key, w.Code)
				}
			}
		}
	}
	if len(rows) != 0 {
		t.Errorf("undocumented in OpenAPI: %v", rows)
	}
	after, err := s.ReadSnapshot(t.Context())
	if err != nil || before.Epoch != after.Epoch || !reflect.DeepEqual(before.Audit, after.Audit) || !reflect.DeepEqual(before.Allocated, after.Allocated) {
		t.Fatal("denied requests changed ledger", err)
	}
	if w := request(t, h, "GET", "/admin/api/v1/overview", reader); w.Code != 200 {
		t.Fatal("reader unavailable", w.Code)
	}
}
