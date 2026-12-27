//go:build linux

package managedgarm

import (
	"reflect"
	"testing"
)

func TestStockIPInspectionPathOnlyFixedDirectExecutables(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid map[string]bool
		want  string
		calls []string
	}{
		{"prefer existing direct path", map[string]bool{"/usr/sbin/ip": true, "/usr/bin/ip": true}, "/usr/sbin/ip", []string{"/usr/sbin/ip"}},
		{"direct usr bin fallback", map[string]bool{"/usr/bin/ip": true}, "/usr/bin/ip", []string{"/usr/sbin/ip", "/usr/bin/ip"}},
		{"neither valid", nil, "", []string{"/usr/sbin/ip", "/usr/bin/ip"}},
		{"never search arbitrary paths", map[string]bool{"/tmp/ip": true, "/sbin/ip": true, "ip": true}, "", []string{"/usr/sbin/ip", "/usr/bin/ip"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			got := stockIPInspectionPath(func(path string) bool {
				calls = append(calls, path)
				return tc.valid[path]
			})
			if got != tc.want || !reflect.DeepEqual(calls, tc.calls) {
				t.Fatalf("selected %q, checked %v; want %q, %v", got, calls, tc.want, tc.calls)
			}
		})
	}
	if stockIPInspectionPath(nil) != "" {
		t.Fatal("missing validator must fail closed")
	}
}
