//go:build linux

package managedwriter

import "testing"

func TestDormantStockRejectsEveryUnfilteredRow(t *testing.T) {
	if !exactEmptyStockArray([]byte(" [ \n\t] ")) {
		t.Fatal("explicit empty stock array refused")
	}
	for _, bad := range []string{"null", "", "{}", "[{}]", "[] []", "[\u00a0]",
		`[{"pool_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","provider_name":"unexpected-remnant"}]`,
	} {
		if exactEmptyStockArray([]byte(bad)) {
			t.Errorf("accepted incomplete or nonempty stock %q", bad)
		}
	}
}
