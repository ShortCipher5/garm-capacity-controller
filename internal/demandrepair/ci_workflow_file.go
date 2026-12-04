package demandrepair

import (
	"bytes"
	"context"
	"crypto/sha1" // Git's blob object identifier; the source of trust is the enrolled authenticated API.
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const ciMaxWorkflowBytes = 512 << 10

// Each pin is an independent operator review of a single immutable read. An
// enrolled caller does not implicitly enroll any repository it calls.
type ciWorkflowFilePin struct {
	Repository   CIRepository
	Path, Commit string
}

type ciWorkflowFileReader struct {
	client *GitHubClient
	pins   map[ciWorkflowLocator]CIRepository
}

// Supply a separately approved Contents-read enrollment. No Actions credential
// is inherited, no permission is requested, and no reader is started by default.
func newCIWorkflowFileReader(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, pins []ciWorkflowFilePin) (*ciWorkflowFileReader, error) {
	if len(pins) == 0 || len(pins) > 256 {
		return nil, ErrObservation
	}
	index := make(map[ciWorkflowLocator]CIRepository, len(pins))
	byID := map[int64]CIRepository{}
	var repos []Repository
	for _, p := range pins {
		r := p.Repository
		name := strings.ToLower(r.Owner + "/" + r.Name)
		loc := ciWorkflowLocator{name, p.Path, p.Commit}
		if r.GitHubID <= 0 || !ciValidReference(CIReferencedWorkflow{Path: name + "/" + p.Path + "@" + p.Commit, SHA: p.Commit}) {
			return nil, ErrObservation
		}
		if _, ok := index[loc]; ok {
			return nil, ErrObservation
		}
		index[loc] = r
		if prev, ok := byID[r.GitHubID]; ok {
			if prev != r {
				return nil, ErrObservation
			}
		} else {
			byID[r.GitHubID] = r
			repos = append(repos, r.Repository)
		}
	}
	c, err := NewCIHealthGitHub(endpoint, authority, ref, resolve, trust, repos)
	if err != nil {
		return nil, err
	}
	return &ciWorkflowFileReader{c, index}, nil
}

func (r *ciWorkflowFileReader) Close() {
	if r != nil {
		r.client.Close()
	}
}

type ciGitTreeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
	Mode string `json:"mode"`
	SHA  string `json:"sha"`
}

func (e *ciGitTreeEntry) UnmarshalJSON(b []byte) error {
	type plain ciGitTreeEntry
	return ciObject(b, (*plain)(e), "path", "type", "mode", "sha")
}

func ciWorkflowObjectSHA(s string) bool {
	return ciSHA(s) && s != "0000000000000000000000000000000000000000"
}

// read resolves only immutable Git object IDs, never API-provided URLs,
// selectors, checkout hashes, symlinks, raw URLs or arbitrary files. It returns
// source bytes only, not proof that any specific job executed them.
func (r *ciWorkflowFileReader) read(ctx context.Context, loc ciWorkflowLocator) ([]byte, error) {
	if r == nil || r.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrObservation
	}
	// Normalize ASCII owner/name only, never the case-sensitive Git path.
	owner, name, ok := strings.Cut(loc.repository, "/")
	if !ok || !segment.MatchString(owner) || !segment.MatchString(name) {
		return nil, ErrObservation
	}
	loc.repository = strings.ToLower(loc.repository)
	repo, ok := r.pins[loc]
	if !ok {
		return nil, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	root := "/repos/" + repo.Owner + "/" + repo.Name
	checkRepo := func() bool {
		var actual ciRepoWire
		return r.client.get(ctx, root, nil, &actual) == nil && actual.matches(repo)
	}
	if !checkRepo() {
		return nil, ErrObservation
	}
	var raw json.RawMessage
	fetch := func(path string) bool { return r.client.get(ctx, root+"/git/"+path, nil, &raw) == nil }
	var commit struct {
		SHA  string          `json:"sha"`
		Tree json.RawMessage `json:"tree"`
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if !fetch("commits/"+loc.commit) || ciObject(raw, &commit, "sha", "tree") != nil || commit.SHA != loc.commit || ciObject(commit.Tree, &tree, "sha") != nil || !ciWorkflowObjectSHA(tree.SHA) {
		return nil, ErrObservation
	}
	current := tree.SHA
	for i, part := range strings.Split(loc.path, "/") {
		var t struct {
			SHA       string           `json:"sha"`
			Truncated *bool            `json:"truncated"`
			Tree      []ciGitTreeEntry `json:"tree"`
		}
		if !fetch("trees/"+current) || ciObject(raw, &t, "sha", "truncated", "tree") != nil || t.SHA != current || t.Truncated == nil || *t.Truncated || len(t.Tree) > 8192 {
			return nil, ErrObservation
		}
		next := ""
		for _, e := range t.Tree {
			if e.Path != part {
				continue
			}
			if next != "" || !ciWorkflowObjectSHA(e.SHA) {
				return nil, ErrObservation
			}
			if i < 2 && (e.Type != "tree" || e.Mode != "040000") || i == 2 && (e.Type != "blob" || (e.Mode != "100644" && e.Mode != "100755")) {
				return nil, ErrObservation
			}
			next = e.SHA
		}
		if next == "" {
			return nil, ErrObservation
		}
		current = next
	}
	var blob struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if !fetch("blobs/"+current) || ciObject(raw, &blob, "sha", "size", "encoding", "content") != nil || blob.SHA != current || blob.Encoding != "base64" || blob.Size < 1 || blob.Size > ciMaxWorkflowBytes || len(blob.Content) > base64.StdEncoding.EncodedLen(blob.Size)*2 {
		return nil, ErrObservation
	}
	// GitHub wraps base64 lines. Bind size and Git's canonical object hash
	// to the exact decoded bytes, including original line endings and BOM.
	data, err := base64.StdEncoding.Strict().DecodeString(blob.Content)
	if err != nil || len(data) != blob.Size || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrObservation
	}
	h := sha1.New()
	fmt.Fprintf(h, "blob %d%c", len(data), 0)
	h.Write(data)
	if hex.EncodeToString(h.Sum(nil)) != current || !checkRepo() || ctx.Err() != nil {
		return nil, ErrObservation
	}
	return data, nil
}
