package adminview

import (
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/firstboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeassembly"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeassettransfer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeplanning"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeregistration"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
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
	matrix, err := os.ReadFile("../../docs/operator-permissions.json")
	var permissions map[string]string
	if err != nil || json.Unmarshal(matrix, &permissions) != nil {
		t.Fatal("missing reviewed matrix")
	}
	for key, role := range rows {
		if permissions[key] != role {
			t.Errorf("missing or changed classification for %s", key)
		}
	}
	for key := range permissions {
		if rows[key] == "" {
			t.Errorf("obsolete classification for %s", key)
		}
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
	if w := request(t, h, "GET", "/admin/api/v1/overview", reader); w.Code != 200 {
		t.Fatal("reader unavailable", w.Code)
	}
	checkGatewayPermissions(t, h, permissions, reader)
	after, err := s.ReadSnapshot(t.Context())
	if err != nil || before.Epoch != after.Epoch || !reflect.DeepEqual(before.Audit, after.Audit) || !reflect.DeepEqual(before.Allocated, after.Allocated) {
		t.Fatal("denied requests changed ledger", err)
	}

}

// Set only the authorization inputs for dedicated services. The real
// dispatcher must distinguish the correct bearer from every other bearer
// before the origin check. No request can reach an external service.
func checkGatewayPermissions(t *testing.T, h *Handler, rows map[string]string, read string) {
	t.Helper()
	h.incusSetup = &setupHandler{}
	h.firstboot = &firstboot.Service{}
	h.bootstrap = &hostbootstrap.Service{}
	h.sshInventory = &sshinventory.Service{}
	h.sshTargets = &sshinventory.Registry{}
	h.rotation = &firstboot.ManagedRotationService{}
	h.nativePlanning = &nativeplanning.Service{}
	h.nativeAssembly = &nativeassembly.Service{}
	h.nativeRegistration = &nativeregistration.Service{}
	h.nativePreparation = map[string]NativePreparationTarget{"fixture": {}}
	h.nativeAssetRegistry = &nativeassettransfer.Registry{}
	h.onboarding = &onboarding.Manager{}
	h.onboardingProbe = true
	management := strings.Repeat("b", 64)
	if err := h.EnableManagement(management); err != nil {
		t.Fatal(err)
	}
	hashes := map[string]*[32]byte{
		"P": &h.onboardingHash, "SSetup": &h.incusSetup.hash, "SAssets": &h.nativeAssetsHash,
		"SInventory": &h.sshHash, "STargetRegistry": &h.sshTargetsHash,
		"SFirstBoot": &h.firstbootHash, "SBootstrap": &h.bootstrapHash,
		"SPreparation": &h.nativePreparationHash, "SRotation": &h.rotationHash,
		"SNativePlanning": &h.nativePlanningHash,
	}
	tokens := map[string]string{"G": read, "W": management}
	for role, hash := range hashes {
		tokens[role] = "synthetic-" + role
		*hash = sha256.Sum256([]byte("Bearer " + tokens[role]))
	}
	hashes["G"] = &h.tokenHash
	hashes["W"] = &h.writeHash
	param := regexp.MustCompile(`\{[^}]+\}`)
	for key, role := range rows {
		if role == "FG" || role == "FJ" {
			role = "G"
		}
		expected := hashes[role]
		if expected == nil {
			continue
		}
		t.Run(key, func(t *testing.T) {
			method, path, _ := strings.Cut(key, " ")
			path = param.ReplaceAllString(path, "fixture")
			for principal, token := range tokens {
				r := httptest.NewRequest(method, "https://example.invalid"+path, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header.Set("Origin", "https://"+r.Host)
				if (adminAuthenticated(r, *expected) && sameOrigin(r)) != (principal == role) {
					t.Fatal("credential selection")
				}
				r.Header.Add("Authorization", "Bearer "+token)
				if adminAuthenticated(r, *expected) {
					t.Fatal("duplicate bearer")
				}
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header.Set("Origin", "null")
				if sameOrigin(r) {
					t.Fatal("opaque origin")
				}
				if role == "G" || role == "W" && path != "/admin/api/v1/policy" {
					continue
				}
				w := httptest.NewRecorder()

				h.ServeHTTP(w, r)
				want := 401
				if role == principal {
					want = 403
				}
				if w.Code != want {
					t.Fatalf("credential or origin check returned %d, expected %d", w.Code, want)
				}
			}
			if role == "G" || role == "W" {
				// Wrong roles must not return data even with management enabled.
				bad := management
				if role == "W" {
					bad = read
				}
				w := request(t, h, method, path, bad)
				if w.Code < 400 {
					t.Fatal("wrong role dispatched")
				}
			}
		})
	}
}
