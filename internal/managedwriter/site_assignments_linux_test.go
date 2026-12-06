//go:build linux

package managedwriter

import (
	"strings"
	"testing"
)

func TestManagedSiteProjectionRefusesInventoryItWouldOtherwiseFilter(t *testing.T) {
	const pool = `{"id":"first","provider_name":"site-provider","repo_id":"repo"}`
	const other = `{"id":"second","provider_name":"site-provider","repo_id":"repo"}`
	providers := map[string]bool{"site-provider": true}
	repos := map[string]bool{"repo": true}
	pools := map[string]bool{"first": true, "second": true}
	complete := "[" + pool + "," + other + "]"
	if _, err := projectCompleteSite([]byte(complete), providers, repos, pools); err != nil {
		t.Fatal("complete inventory refused", err)
	}
	for _, raw := range []string{
		"[" + pool + "]",
		"[" + pool + "," + other + "," + pool + "]",
		"[" + pool + "," + pool + "]",
		strings.Replace(complete, `"second"`, `"unconfigured"`, 1),
		strings.Replace(complete, `"site-provider"`, `"different"`, 1),
		strings.Replace(complete, `"repo_id":"repo"`, `"repo_id":"different"`, 1),
		strings.Replace(complete, `"repo_id":"repo"`, `"repo_id":"repo","org_id":"org"`, 1),
	} {
		if out, err := projectCompleteSite([]byte(raw), providers, repos, pools); err == nil || out != nil {
			t.Fatal("filtered or ambiguous inventory returned installed assignment evidence")
		}
	}
}
