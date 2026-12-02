package protectedboot

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
)

const (
	lockedLayoutV3Domain = "garm-protected-runner-layout/v3\x00"
	lockedLayoutV3Bytes  = 1 << 20
	lockedLayoutV3Leaves = 12000
	lockedV3ScopeIndex   = 6
)

// lockedRunnerLayoutV3 is only a canonical path, content-pin and link-literal
// inventory. It is intentionally not accepted by the active boot codec or any
// policy, assembly, host, or image approval path.
type lockedRunnerLayoutV3 struct {
	Files map[string]string `json:"files"`
	Links map[string]string `json:"links"`
}

func decodeLockedRunnerLayoutV3(raw []byte, expectedDigest string) (lockedRunnerLayoutV3, error) {
	if len(raw) == 0 || len(raw) > lockedLayoutV3Bytes || !lockedV3Pin(expectedDigest) {
		return lockedRunnerLayoutV3{}, ErrPayload
	}
	var out lockedRunnerLayoutV3
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || !out.valid() {
		return lockedRunnerLayoutV3{}, ErrPayload
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(raw, canonical) || Hash([]byte(lockedLayoutV3Domain+string(raw))) != expectedDigest {
		return lockedRunnerLayoutV3{}, ErrPayload
	}
	return out, nil
}

func (l lockedRunnerLayoutV3) valid() bool {
	// Empty links is an explicit v3 value, not absent/null or a v1 downgrade.
	if l.Links == nil || len(l.Links) > 6 || len(l.Files)+len(l.Links) > lockedLayoutV3Leaves ||
		!lockedV3Pin(l.Files["bin/Runner.Listener"]) || !lockedV3Pin(l.Files["bin/Runner.Listener.dll"]) {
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
		if !lockedV3Path(name) || !lockedV3Pin(digest) || !clearAncestors(name) {
			return false
		}
	}
	for name, literal := range l.Links {
		target, ok := lockedV3LinkTarget(name, literal)
		_, overlap := l.Files[name]
		// Hash syntax is not a file type or executable-mode proof. Both must
		// be independently checked before any staged pair can reach a boot.
		if !ok || overlap || !clearAncestors(name) || !lockedV3Pin(l.Files[target]) {
			return false
		}
	}
	return true
}

func lockedV3Pin(value string) bool {
	return ValidHash(value) && value != "0000000000000000000000000000000000000000000000000000000000000000"
}

func lockedV3Path(name string) bool {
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
		if i == lockedV3ScopeIndex && part[0] == '@' {
			// The single scope component exists only here and cannot itself
			// be a regular leaf. No generic @ alphabet or scope guessing.
			if len(parts) <= i+1 || parts[0] != "externals" ||
				parts[2] != "lib" || parts[3] != "node_modules" || parts[4] != "npm" || parts[5] != "node_modules" ||
				!lockedV3Scope(parts[1], part) {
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

func lockedV3Scope(node, scope string) bool {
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

// lockedV3LinkTarget is restricted to the same six synthetic shape references
// as stage-v3; it does not determine what an approved archive actually has.
func lockedV3LinkTarget(name, literal string) (string, bool) {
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
