//go:build linux

package tier1writer_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Serve the same canonical ledger that the two independent provisioners
// are driving. The test never supplies a synthetic overview payload.
func checkConcurrentBrowser(t *testing.T, x *tier1writer.UnattendedFixture, phase string) {
	t.Helper()
	assets := os.Getenv("GARM_TURNOVER_BROWSER_ASSETS")
	if assets == "" {
		return
	}
	root, err := os.OpenRoot(assets)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	read := strings.Repeat("f", 64)
	admin, err := adminview.New(x.Server.Store(), read, root, false)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(admin)
	defer srv.Close()
	spki := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	manifest, err := json.Marshal(map[string]string{"origin": srv.URL, "spki": base64.StdEncoding.EncodeToString(spki[:]), "read": read, "phase": phase})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "concurrent.json")
	if err := os.WriteFile(path, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "../../web/e2e/concurrent-pools.mjs", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("concurrent browser %s: %v\n%s", phase, err, out)
	}
	t.Logf("verified concurrent pool overview in Chromium (%s)", phase)
}
