package managedfleet

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pool = "22222222-2222-4222-8222-222222222222"
const repo = "33333333-3333-4333-8333-333333333333"
const binding = `{"pool_id":"` + pool + `","repository_id":"` + repo + `","provider_name":"extra"}`

func TestProtectedScopeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approved")
	put := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	start := map[string]bool{"original": true}
	for _, raw := range []string{"", "null", "[] {}", "[" + binding + "," + binding + "]", "[" + strings.Replace(binding, "extra", "", 1) + "]", "[" + strings.Replace(binding, "{", `{"provider_name":"other",`, 1) + "]", "[" + strings.Replace(binding, "{", `{"url":"unused",`, 1) + "]", "[" + strings.Replace(binding, "pool_id", "Pool_ID", 1) + "]", "[" + strings.Replace(binding, repo, "invalid", 1) + "]"} {
		put(raw)
		if _, err := Open(path, pool, start); err == nil {
			t.Fatalf("accepted malformed approval %q", raw)
		}
		if v, err := Open(path, "original", start); err != nil || !v.Allows("original", start) {
			t.Fatal("blocked original recovery")
		}
	}
	put("[" + binding + "]")
	if _, err := Open(path, pool, map[string]bool{pool: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, "", map[string]bool{pool: true}); err == nil {
		t.Fatal("startup overlap accepted")
	}
	v, err := Open(path, pool, start)
	if err != nil || !v.Current() || !v.Allows(pool, start) || v.Allows("other", start) {
		t.Fatal("approved scope unavailable")
	}
	providers, repos := v.Metadata(pool, map[string]bool{"original": true}, map[string]bool{"original": true})
	if !maps.Equal(providers, map[string]bool{"extra": true}) || !maps.Equal(repos, map[string]bool{repo: true}) {
		t.Fatal("unrelated metadata scope exposed")
	}
	put("[]")
	if v.Current() {
		t.Fatal("change during read ignored")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, "", start); err == nil {
		t.Fatal("public file accepted")
	}
}
