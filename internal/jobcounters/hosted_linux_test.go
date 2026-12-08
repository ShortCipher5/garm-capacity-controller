package jobcounters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A real kernel accounting read on GitHub's disposable hosted VM. This
// samples the test process's own service cgroup only. It neither starts a
// runner nor proves a production job's identity or attribution.
func TestHostedSelfCgroup(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("requires disposable GitHub-hosted runner")
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			t.Fatal("not a non-root service cgroup")
		}
		dir, err := os.Open(filepath.Join("/sys/fs/cgroup", path))
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		got, err := Capture(t.Context(), dir, "")
		if err != nil || got.CgroupIno == 0 || got.CPUNanos == nil ||
			got.DiskReadBytes != nil || got.DiskWriteBytes != nil {
			t.Fatalf("real CPU accounting missing or unenrolled disk released: %v", err)
		}
		return
	}
	t.Fatal("unified cgroup membership missing")
}
