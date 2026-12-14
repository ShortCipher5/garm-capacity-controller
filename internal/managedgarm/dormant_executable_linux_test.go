package managedgarm

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestDormantExecutableLayout(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned executable fixtures; run test binary in unshare -Ur")
	}
	const payload = "pinned stock fixture"
	expected := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"direct", true}, {"merged", true}, {"bad-direct-valid-alternate", false}, {"wrong-parent", false}, {"parent-link", false}, {"leaf-link", false}, {"wrong-inode", false}, {"wrong-digest", false}, {"writable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.MkdirAll(dir+"/usr/bin", 0755))
			must(os.WriteFile(dir+"/usr/bin/garm", []byte(payload), 0555))
			must(os.WriteFile(dir+"/other", []byte(payload), 0555))
			actual := "/usr/bin/garm"
			digest := expected
			switch tc.name {
			case "direct", "bad-direct-valid-alternate":
				must(os.Mkdir(dir+"/bin", 0755))
				if tc.name == "direct" {
					actual = "/bin/garm"
					must(os.WriteFile(dir+actual, []byte(payload), 0555))
				} else {
					must(os.WriteFile(dir+"/bin/garm", []byte("different"), 0555))
				}
			case "wrong-parent":
				must(os.Symlink("./usr/bin", dir+"/bin"))
			default:
				must(os.Symlink("usr/bin", dir+"/bin"))
				switch tc.name {
				case "parent-link":
					must(os.Rename(dir+"/usr/bin", dir+"/usr/real"))
					must(os.Symlink("real", dir+"/usr/bin"))
				case "leaf-link":
					must(os.Rename(dir+actual, dir+"/usr/bin/real"))
					must(os.Symlink("real", dir+actual))
				case "wrong-inode":
					actual = "/other"
				case "wrong-digest":
					digest = fmt.Sprintf("%x", sha256.Sum256([]byte("different")))
				case "writable":
					must(os.Chmod(dir+actual, 0777))
				}
			}
			running, err := os.Stat(dir + actual)
			must(err)
			root, err := os.OpenRoot(dir)
			must(err)
			defer root.Close()
			if got := verifyDormantExecutable(root, digest, running); (got == nil) != tc.ok {
				t.Fatalf("verifyDormantExecutable = %v, want success=%t", got, tc.ok)
			}
		})
	}
}
