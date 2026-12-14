package protectedboot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestStockSizedCompactLayoutV4Bootstrap(t *testing.T) {
	files := map[string]string{
		"bin/Runner.Listener": Hash([]byte("listener")), "bin/Runner.Listener.dll": Hash([]byte("dll")),
		"externals/node20/lib/node_modules/npm/bin/npm-cli.js": Hash([]byte("target")),
	}
	for i := 0; i < 9385; i++ {
		files[fmt.Sprintf("externals/node20/lib/node_modules/npm/node_modules/@npmcli/stock-like-directory-%08d/some-nested-package-long-name.js", i)] = Hash([]byte{byte(i)})
	}
	links := map[string]string{"externals/node20/bin/npm": "../lib/node_modules/npm/bin/npm-cli.js"}
	raw, _ := json.Marshal(RunnerLayoutV4{files, links})
	if len(raw) <= 1<<20 || len(raw) > LayoutV4MaxBytes {
		t.Fatalf("unexpected inventory size %d", len(raw))
	}
	digest := RunnerLayoutV4Digest(raw)
	got, err := DecodeRunnerLayoutV4(raw, digest)
	if err != nil || len(got.Files) != 9388 || len(got.Links) != 1 {
		t.Fatalf("inventory: %v", err)
	}
	p := fixture(t)
	p.Image = ImageDescriptor{InitSHA256: Hash([]byte("init")), LauncherSHA256: Hash([]byte("init")),
		BundleDigest: digest, RunnerRelease: PinnedRunnerRelease, UID: 1001, GID: 1001,
		Layout: &ImageLayout{Version: RunnerLayoutV4Version, SHA256: digest, ListenerSHA256: files["bin/Runner.Listener"]}}
	wire, _ := json.Marshal(p)
	if len(wire) >= 1<<20 || bytes.Contains(wire, []byte(`"files"`)) {
		t.Fatal("large inventory leaked into bootstrap")
	}
	decoded, err := Decode(wire)
	if err != nil || decoded.Image.ListenerSHA256() != p.Image.Layout.ListenerSHA256 {
		t.Fatal(err)
	}
	clone := CloneDescriptor(decoded.Image)
	clone.Layout.SHA256 = Hash([]byte("not original"))
	if ValidateDescriptor(clone) == nil || ValidateDescriptor(decoded.Image) != nil {
		t.Fatal("bad or aliased digest")
	}
	p.Image.Files = files
	if ValidateDescriptor(p.Image) == nil {
		t.Fatal("mixed descriptor accepted")
	}
	for _, v := range [][]byte{raw[:len(raw)-1], append(append([]byte(nil), raw...), ' '), bytes.Replace(raw, []byte("../lib/"), []byte("../../"), 1),
		[]byte(strings.Repeat(" ", LayoutV4MaxBytes+1))} {
		if _, err := DecodeRunnerLayoutV4(v, RunnerLayoutV4Digest(v)); err == nil {
			t.Fatal("bad inventory accepted with matching digest")
		}
	}
}

// Optional installed-input check; the harness independently verifies the upstream
// SHA before it projects the archive to these bytes. This test does not claim boot.
func TestExactArchiveLayoutV4Interoperability(t *testing.T) {
	path := os.Getenv("GARM_PROTECTED_V4_EXACT_LAYOUT")
	digest := os.Getenv("GARM_PROTECTED_V4_EXACT_LAYOUT_SHA256")
	if path == "" && digest == "" {
		t.Skip("official runner layout projection not supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRunnerLayoutV4(raw, digest)
	if err != nil || len(got.Files) != 9388 || len(got.Links) != 6 || len(raw) != 1413703 {
		t.Fatalf("official archive projection rejected: %d files, %d links, %d bytes: %v", len(got.Files), len(got.Links), len(raw), err)
	}
}
