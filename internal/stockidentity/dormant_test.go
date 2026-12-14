package stockidentity

import (
	"strings"
	"testing"
)

func TestDormantExplicitStockProjection(t *testing.T) {
	base := `{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","repo_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","provider_name":"stock","flavor":"small","image":"stock","os_type":"linux","os_arch":"amd64",%s}`
	fields := `"enabled":false,"max_runners":1,"min_idle_runners":0`
	raw := func(s string) []byte { return []byte(strings.Replace(base, "%s", s, 1)) }
	if !disabledOneSlot(raw(fields)) {
		t.Fatal("valid explicit read refused")
	}
	for _, bad := range []string{
		`"max_runners":1,"min_idle_runners":0`, `"enabled":false,"min_idle_runners":0`, `"enabled":false,"max_runners":1`,
		`"enabled":null,"max_runners":1,"min_idle_runners":0`, `"enabled":true,"max_runners":1,"min_idle_runners":0`,
		`"enabled":false,"max_runners":2,"min_idle_runners":0`, `"enabled":false,"max_runners":1,"min_idle_runners":1`,
		`"enabled":false,"max_runners":1.0,"min_idle_runners":0`, fields + `,"Enabled":true`, fields + `,"enabled":false`,
	} {
		if disabledOneSlot(raw(bad)) {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := NormalizeDormantStock022(raw(`"max_runners":1`)); err != nil {
		t.Fatal("real stock omitempty shape refused", err)
	}
	for _, bad := range []string{`"enabled":true,"max_runners":1`, `"min_idle_runners":1,"max_runners":1`,
		`"enabled":null,"max_runners":1`, `"min_idle_runners":null,"max_runners":1`, `"max_runners":2`, `"enabled":false`} {
		if _, err := NormalizeDormantStock022(raw(bad)); err == nil {
			t.Errorf("unsafe stock state accepted %s", bad)
		}
	}
}
