package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPairInventory(t *testing.T) {
	raw := `{"challenge":"` + strings.Repeat("a", 64) + `","observation":{"host":"a","host_identity_sha256":"` + strings.Repeat("b", 64) + `","boot_id":"630251ab-f9cb-4049-97f3-94ac7b5151ff","generations":[]}}`
	for i, data := range []string{raw, strings.Replace(raw, "[]", "null", 1), strings.Replace(raw, "[]", "[{}]", 1), raw + raw, strings.Replace(raw, "challenge", "unknown", 1)} {
		var out bytes.Buffer
		if err := checkInventory(strings.NewReader(data), &out); (err == nil) != (i == 0) || (i != 0 && out.Len() != 0) {
			t.Fatalf("inventory %d err=%v", i, err)
		}
	}
}
