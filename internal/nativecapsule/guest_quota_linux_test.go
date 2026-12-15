package nativecapsule

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
)

// Text readback contract only. No kernel enforcement is simulated by these files.
func TestGuestQuotaReadback(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	write := func(k, v string) {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	limits := nativeboundary.Limits{MemoryBytes: 2147483648, CPUMilli: 2000, Tasks: 4096}
	files := map[string]string{"cpu.max": "75000 100000", "cpu.max.burst": "0", "memory.max": "2147483648", "memory.swap.max": "0", "pids.max": "4096", "cpuset.cpus.effective": "2-3"}
	for k, v := range files {
		write(k, v)
	}
	if readGuestBudget(int(f.Fd()), limits, 750) != nil {
		t.Fatal("matching quota refused")
	}
	for k, v := range map[string]string{"cpu.max": "max 100000", "cpu.max.burst": "1", "memory.max": "max", "memory.swap.max": "1", "cpuset.cpus.effective": "0-5"} {
		write(k, v)
		if readGuestBudget(int(f.Fd()), limits, 750) == nil {
			t.Fatal("ignored drift", k)
		}
		write(k, files[k])
	}
}
