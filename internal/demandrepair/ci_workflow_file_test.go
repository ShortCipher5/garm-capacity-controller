package demandrepair

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCIWorkflowFileExactRead(t *testing.T) {
	repo := CIRepository{Repository{GarmID: "fixture", Host: "github.example", Owner: "Example", Name: "Project"}, 42}
	path := ".github/workflows/Build.yml"
	source := "name: example\r\njobs: {}\r\n"
	commit, root, gh, wf := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)
	blob := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d%c%s", len(source), 0, source))))
	loc := ciWorkflowLocator{"example/project", path, commit}
	const pre = "/repos/Example/Project"
	expected := []string{pre, pre + "/git/commits/" + commit, pre + "/git/trees/" + root, pre + "/git/trees/" + gh, pre + "/git/trees/" + wf, pre + "/git/blobs/" + blob, pre}
	for _, fault := range []string{"", "not enrolled", "mutable selector", "wrong path case", "other repo", "unicode alias", "canceled", "replaced repo", "ID changes", "commit mismatch", "tree mismatch", "partial tree", "unspecified completeness", "missing file", "duplicate file", "symlink parent", "symlink file", "submodule file", "alias mode", "forbidden", "redirect", "oversized HTTP body", "wrong blob SHA", "wrong byte hash", "wrong size", "over file limit", "bad encoding", "invalid base64"} {
		t.Run("read/"+fault, func(t *testing.T) {
			var reads, resolves atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idx := int(reads.Add(1)) - 1
				if idx >= len(expected) || r.URL.Path != expected[idx] || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-secret" {
					t.Errorf("unexpected request %d %s", idx, r.URL.Path)
					w.WriteHeader(400)
					return
				}
				send := func(x any) { _ = json.NewEncoder(w).Encode(x) }
				switch idx {
				case 0, 6:
					id := 42
					if fault == "replaced repo" || idx == 6 && fault == "ID changes" {
						id = 55
					}
					send(map[string]any{"id": id, "full_name": "EXAMPLE/project"})
				case 1:
					sha := commit
					if fault == "commit mismatch" {
						sha = gh
					}
					send(map[string]any{"sha": sha, "tree": map[string]string{"sha": root}})
				case 2, 3, 4:
					k := idx - 2
					next := []string{gh, wf, blob}[k]
					typ := []string{"tree", "tree", "blob"}[k]
					mode := []string{"040000", "040000", "100644"}[k]
					part := []string{".github", "workflows", "Build.yml"}[k]
					if idx == 2 && fault == "symlink parent" || idx == 4 && fault == "symlink file" {
						typ = "blob"
						mode = "120000"
					}
					if idx == 4 && fault == "submodule file" {
						typ = "commit"
						mode = "160000"
					}
					if idx == 4 && fault == "missing file" {
						part = "build.yml"
					}
					entry := map[string]string{"sha": next, "type": typ, "mode": mode, "path": part, "url": "https://never-follow.invalid/"}
					if fault == "alias mode" {
						delete(entry, "mode")
						entry["Mode"] = mode
					}
					entries := []map[string]string{entry}
					if idx == 4 && fault == "duplicate file" {
						entries = append(entries, entry)
					}
					obj := map[string]any{"sha": []string{root, gh, wf}[k], "truncated": fault == "partial tree", "tree": entries}
					if fault == "unspecified completeness" {
						delete(obj, "truncated")
					}
					if fault == "tree mismatch" {
						obj["sha"] = commit
					}
					send(obj)
				case 5:
					enc := base64.StdEncoding.EncodeToString([]byte(source))
					obj := map[string]any{"sha": blob, "size": len(source), "content": enc[:4] + "\n" + enc[4:], "encoding": "base64"}
					switch fault {
					case "oversized HTTP body":
						fmt.Fprint(w, strings.Repeat(" ", 4<<20)+`{}`)
						return
					case "forbidden":
						w.WriteHeader(403)
						return
					case "redirect":
						http.Redirect(w, r, "/do-not-follow", 302)
						return
					case "wrong blob SHA":
						obj["sha"] = commit
					case "wrong byte hash":
						obj["content"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(source, "example", "changed", 1)))
					case "wrong size":
						obj["size"] = 1
					case "over file limit":
						obj["size"] = ciMaxWorkflowBytes + 1
					case "bad encoding":
						obj["encoding"] = "none"
					case "invalid base64":
						obj["content"] = "not base64"
					}
					send(obj)
				}
			}))
			defer srv.Close()
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			pin := ciWorkflowFilePin{repo, path, commit}
			mk := func(pins []ciWorkflowFilePin) (*ciWorkflowFileReader, error) {
				return newCIWorkflowFileReader(srv.URL, repo.Host, "reviewed-contents", func(_ context.Context, ref string) (string, error) {
					if ref != "reviewed-contents" {
						t.Error("credential substitution")
					}
					resolves.Add(1)
					return "fixture-secret", nil
				}, &tls.Config{RootCAs: pool}, pins)
			}
			rr, err := mk([]ciWorkflowFilePin{pin})
			if err != nil {
				t.Fatal(err)
			}
			defer rr.Close()
			l := loc
			c, stop := context.WithCancel(context.Background())
			defer stop()
			beforeNetwork := true
			switch fault {
			case "not enrolled":
				l.commit = strings.Repeat("9", 40)
			case "mutable selector":
				l.commit = "refs/heads/main"
			case "wrong path case":
				l.path = ".github/workflows/build.yml"
			case "other repo":
				l.repository = "other/project"
			case "unicode alias":
				l.repository = "examplK/project"
			case "canceled":
				stop()
			default:
				beforeNetwork = false
			}
			data, err := rr.read(c, l)
			if fault == "" {
				if err != nil || string(data) != source || int(reads.Load()) != len(expected) {
					t.Fatalf("read %q, %v, requests=%d", data, err, reads.Load())
				}
				for _, pins := range [][]ciWorkflowFilePin{nil, {pin, pin}, {{repo, path, "main"}}, {{repo, ".github/workflows/../Build.yml", commit}}, {{repo, path + "@main", commit}}, {{CIRepository{repo.Repository, 0}, path, commit}}} {
					if z, e := mk(pins); e == nil {
						z.Close()
						t.Error("accepted invalid enrollment")
					}
				}
			} else if err != ErrObservation || data != nil {
				t.Fatalf("returned data=%q err=%v", data, err)
			}
			if beforeNetwork && (reads.Load() != 0 || resolves.Load() != 0) {
				t.Fatal("unapproved read reached credential or transport")
			}
		})
	}
}
