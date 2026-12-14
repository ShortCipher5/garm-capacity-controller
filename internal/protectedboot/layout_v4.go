package protectedboot

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
)

const (
	layoutV4Domain     = "garm-protected-runner-layout/v4\x00"
	LayoutV4MaxBytes   = 2 << 20
	layoutV4Leaves     = 12000
	layoutV4ScopeIndex = 6
)

// RunnerLayoutV4 is the exact digest-bound inventory carried in the protected
// image, not in the small delivered bootstrap payload.
type RunnerLayoutV4 struct {
	Files map[string]string `json:"files"`
	Links map[string]string `json:"links"`
}

func DecodeRunnerLayoutV4(raw []byte, expectedDigest string) (RunnerLayoutV4, error) {
	if len(raw) == 0 || len(raw) > LayoutV4MaxBytes || !layoutV4Pin(expectedDigest) {
		return RunnerLayoutV4{}, ErrPayload
	}
	var out RunnerLayoutV4
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || !out.valid() {
		return RunnerLayoutV4{}, ErrPayload
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) || RunnerLayoutV4Digest(raw) != expectedDigest {
		return RunnerLayoutV4{}, ErrPayload
	}
	return out, nil
}

func (l RunnerLayoutV4) valid() bool {
	// Empty links is an explicit v4 value, not absent/null or a v1 downgrade.
	if l.Links == nil || len(l.Links) > 6 || len(l.Files)+len(l.Links) > layoutV4Leaves ||
		!layoutV4Pin(l.Files["bin/Runner.Listener"]) || !layoutV4Pin(l.Files["bin/Runner.Listener.dll"]) {
		return false
	}
	clearAncestors := func(name string) bool {
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			_, file := l.Files[p]
			_, link := l.Links[p]
			if file || link {
				return false
			}
		}
		return true
	}
	for name, digest := range l.Files {
		if !layoutV4Path(name) || !layoutV4Pin(digest) || !clearAncestors(name) {
			return false
		}
	}
	for name, literal := range l.Links {
		target, ok := LayoutV4LinkTarget(name, literal)
		_, overlap := l.Files[name]
		// Hash syntax is not a file type or executable-mode proof. Both must
		// be independently checked before any staged pair can reach a boot.
		if !ok || overlap || !clearAncestors(name) || !layoutV4Pin(l.Files[target]) {
			return false
		}
	}
	return true
}

func layoutV4Pin(value string) bool {
	return ValidHash(value) && value != "0000000000000000000000000000000000000000000000000000000000000000"
}

func layoutV4Path(name string) bool {
	if len(name) > 240 {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 || len(parts) > 32 || (parts[0] != "bin" && parts[0] != "externals") {
		return false
	}
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		if i == layoutV4ScopeIndex && part[0] == '@' {
			// The single scope component exists only here and cannot itself
			// be a regular leaf. No generic @ alphabet or scope guessing.
			if len(parts) <= i+1 || parts[0] != "externals" ||
				parts[2] != "lib" || parts[3] != "node_modules" || parts[4] != "npm" || parts[5] != "node_modules" ||
				!layoutV4Scope(parts[1], part) {
				return false
			}
			continue
		}
		for j := 0; j < len(part); j++ {
			c := part[j]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '+' || c == '-') {
				return false
			}
		}
	}
	return true
}

func layoutV4Scope(node, scope string) bool {
	if node != "node20" && node != "node24" {
		return false
	}
	switch scope {
	case "@isaacs", "@npmcli", "@sigstore", "@tufjs":
		return true
	case "@pkgjs":
		return node == "node20"
	case "@gar":
		return node == "node24"
	default:
		return false
	}
}

// LayoutV4LinkTarget permits only the exact stock Node 20/24 launch links.
func LayoutV4LinkTarget(name, literal string) (string, bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "externals" || (parts[1] != "node20" && parts[1] != "node24") || parts[2] != "bin" {
		return "", false
	}
	var expected string
	switch parts[3] {
	case "corepack":
		expected = "../lib/node_modules/corepack/dist/corepack.js"
	case "npm":
		expected = "../lib/node_modules/npm/bin/npm-cli.js"
	case "npx":
		expected = "../lib/node_modules/npm/bin/npx-cli.js"
	default:
		return "", false
	}
	if literal != expected {
		return "", false
	}
	return path.Join(path.Dir(name), expected), true
}

const RunnerLayoutV4Version = "protected-runner-layout/v4"
const RunnerLayoutV4Path = "/usr/lib/garm-capacity/protected-runner-layout-v4.json"

func RunnerLayoutV4Digest(raw []byte) string { return Hash([]byte(layoutV4Domain + string(raw))) }
