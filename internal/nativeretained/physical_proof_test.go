package nativeretained

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPhysicalProofRejectsAmbiguousNestedIdentities(t *testing.T) {
	var d PhysicalProofDescriptor
	raw, err := json.Marshal(d)
	if err != nil || strictPhysicalProofJSON(append(raw, '\n'), &d) != nil {
		t.Fatal("owner encoding must round trip")
	}
	for _, field := range []string{"owner", "original", "delete"} {
		prefix := []byte(`"` + field + `":{`)
		for _, extra := range []string{`"domain_id":"duplicate",`, `"Domain_ID":"alias",`, `"unexpected":null,`} {
			changed := bytes.Replace(raw, prefix, append(prefix, []byte(extra)...), 1)
			if strictPhysicalProofJSON(changed, &d) == nil {
				t.Fatalf("ambiguous %s field accepted", field)
			}
		}
	}
}
