package managedgarm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStockEgressStartupRejectsConsumedGeneration(t *testing.T) {
	dir := t.TempDir()
	old := strings.Repeat("a", 64)
	successor := strings.Repeat("b", 64)
	claim, e := stockEgressClaimPath(dir, old)
	if e != nil || stockEgressClaimAbsent(dir, old) != nil {
		t.Fatal("fresh generation")
	}
	for _, create := range []func() error{func() error { return os.WriteFile(claim, []byte("partial-claim"), 0600) }, func() error { return os.Symlink(filepath.Join(dir, "missing"), claim) }, func() error { return os.Mkdir(claim, 0700) }} {
		if e := create(); e != nil {
			t.Fatal(e)
		}
		if stockEgressClaimAbsent(dir, old) == nil {
			t.Fatal("old generation resurrected while claim exists")
		}
		if stockEgressClaimAbsent(dir, successor) != nil {
			t.Fatal("unrelated successor denied")
		}
		if e := os.Remove(claim); e != nil {
			t.Fatal(e)
		}
	}
	if stockEgressClaimAbsent(dir, "../escape") == nil {
		t.Fatal("invalid generation accepted")
	}
}
