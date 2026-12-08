package protectedboot

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
)

const (
	lockedLayoutV2Version = "protected-runner-layout/v2"
	lockedLayoutV2Domain  = "garm-protected-runner-layout/v2\x00"
	lockedLayoutV2Bytes   = 1 << 20
	lockedLayoutV2Leaves  = 12000
)

// lockedRunnerLayoutV2 is the proposed, inactive regular/link inventory used
// by both the assembly-to-descriptor golden contract and its descriptor check.
// It grants no filesystem or boot authority and has no active callers.
type lockedRunnerLayoutV2 struct {
	Files map[string]string `json:"files"`
	Links map[string]string `json:"links"`
}

// lockedRunnerDescriptorV2 leaves the live v1 ImageDescriptor unchanged. The
// enclosing policy, not these bytes, must bind the whole image descriptor and
// its fingerprint to an independently approved staged and assembled artifact.
type lockedRunnerDescriptorV2 struct {
	ImageDescriptor
	LayoutVersion string            `json:"layout_version"`
	Links         map[string]string `json:"links"`
}

func decodeLockedRunnerLayoutV2(raw []byte, expectedDigest string) (lockedRunnerLayoutV2, error) {
	var out lockedRunnerLayoutV2
	if !decodeLockedV2Canonical(raw, &out) || !out.valid() || Hash([]byte(lockedLayoutV2Domain+string(raw))) != expectedDigest {
		return lockedRunnerLayoutV2{}, ErrPayload
	}
	return out, nil
}

func decodeLockedRunnerDescriptorV2(raw []byte, expectedBundleDigest string) (lockedRunnerDescriptorV2, error) {
	var out lockedRunnerDescriptorV2
	if !decodeLockedV2Canonical(raw, &out) || out.LayoutVersion != lockedLayoutV2Version ||
		!out.ImageDescriptor.Valid() || !lockedV2Pin(out.InitSHA256) || out.InitSHA256 != out.LauncherSHA256 ||
		out.BundleDigest != expectedBundleDigest {
		return lockedRunnerDescriptorV2{}, ErrPayload
	}
	layout, err := json.Marshal(lockedRunnerLayoutV2{Files: out.Files, Links: out.Links})
	if err != nil {
		return lockedRunnerDescriptorV2{}, ErrPayload
	}
	if _, err = decodeLockedRunnerLayoutV2(layout, expectedBundleDigest); err != nil {
		return lockedRunnerDescriptorV2{}, ErrPayload
	}
	return out, nil
}

func decodeLockedV2Canonical(raw []byte, dst any) bool {
	if len(raw) == 0 || len(raw) > lockedLayoutV2Bytes {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, b)
}

func (l lockedRunnerLayoutV2) valid() bool {
	if len(l.Files) == 0 || len(l.Links) == 0 || len(l.Links) > 6 ||
		len(l.Files)+len(l.Links) > lockedLayoutV2Leaves ||
		!lockedV2Pin(l.Files["bin/Runner.Listener"]) || !lockedV2Pin(l.Files["bin/Runner.Listener.dll"]) {
		return false
	}
	leaves := func(name string) bool {
		_, file := l.Files[name]
		_, link := l.Links[name]
		return file || link
	}
	validLeaf := func(name string) bool {
		if !lockedV2Path(name) {
			return false
		}
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			if leaves(p) {
				return false
			}
		}
		return true
	}
	for name, digest := range l.Files {
		if !lockedV2Pin(digest) || !validLeaf(name) {
			return false
		}
	}
	for name, literal := range l.Links {
		target, ok := lockedV2LinkTarget(name, literal)
		_, overlap := l.Files[name]
		// Content hashes are the wire contract. Target mode, size, ownership,
		// link inode and safe regular readback are checked by separate layers.
		if !ok || overlap || !validLeaf(name) || !lockedV2Pin(l.Files[target]) {
			return false
		}
	}
	return true
}

func lockedV2Pin(value string) bool {
	return ValidHash(value) && value != strings.Repeat("0", 64)
}

func lockedV2Path(name string) bool {
	if len(name) > 240 {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 2 || len(parts) > 32 || (parts[0] != "bin" && parts[0] != "externals") {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '+' || c == '-') {
				return false
			}
		}
	}
	return true
}

// lockedV2LinkTarget mirrors the closed set of observed shapes in the v2
// staging source. These literals themselves are not publisher provenance or
// approval of any release, subset, or artifact.
func lockedV2LinkTarget(name, literal string) (string, bool) {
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
