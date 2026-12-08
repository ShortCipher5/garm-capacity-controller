package protectedboot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestLockedRunnerLayoutV3SharedConformance(t *testing.T) {
	var fixture struct {
		Synthetic bool `json:"synthetic"`
		Inputs    struct {
			Base map[string]string `json:"base_files"`
		} `json:"synthetic_inputs"`
		Cases []struct {
			ID       string            `json:"id"`
			Extra    map[string]string `json:"extra_files"`
			Links    json.RawMessage   `json:"links"`
			Expected map[string]bool   `json:"expected"`
			Vectors  map[string]struct {
				Canonical string `json:"canonical_ascii"`
				Digest    string `json:"digest_sha256"`
			} `json:"wire_vectors"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile("testdata/runner_layout_conformance_prototype.json")
	if err != nil {
		t.Fatal(err)
	}
	const fixtureDigest = "42a8b90312fcda9c9e761ffdf9342bf1c3a489b29f8f6ee411703b963211a383"
	if Hash(raw) != fixtureDigest {
		t.Fatal("standalone conformance fixture changed")
	}
	if err = json.Unmarshal(raw, &fixture); err != nil || !fixture.Synthetic || len(fixture.Cases) != 12 {
		t.Fatalf("not the reviewed synthetic conformance fixture: %v", err)
	}
	for _, c := range fixture.Cases {
		t.Run(c.ID, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range fixture.Inputs.Base {
				files[k] = v
			}
			for k, v := range c.Extra {
				files[k] = v
			}
			// Preserve the difference between omitted, null and an explicit
			// empty object, but independently encode Go map key order.
			var linkBytes json.RawMessage
			if c.Links != nil {
				var links map[string]string
				if err := json.Unmarshal(c.Links, &links); err != nil {
					t.Fatal(err)
				}
				linkBytes, err = json.Marshal(links)
				if err != nil {
					t.Fatal(err)
				}
			}
			body, err := json.Marshal(struct {
				Files map[string]string `json:"files"`
				Links json.RawMessage   `json:"links,omitempty"`
			}{files, linkBytes})
			if err != nil {
				t.Fatal(err)
			}

			pinV3 := Hash([]byte(lockedLayoutV3Domain + string(body)))
			out, err := decodeLockedRunnerLayoutV3(body, pinV3)
			if c.Expected["proposed_boot_v3_layout_model"] {
				want, ok := c.Vectors["v3"]
				if err != nil || !ok || out.Links == nil || string(body) != want.Canonical || pinV3 != want.Digest {
					t.Fatalf("v3 refused or changed independently generated shared golden: %v", err)
				}
			} else if !errors.Is(err, ErrPayload) || out.Files != nil || out.Links != nil {
				t.Fatalf("v3 returned layout for a refused row: %v", err)
			}
			pinV2 := Hash([]byte(lockedLayoutV2Domain + string(body)))
			if _, err := decodeLockedRunnerLayoutV3(body, pinV2); !errors.Is(err, ErrPayload) {
				t.Fatal("v3 accepted a v2-domain digest")
			}
			gotV2, err := decodeLockedRunnerLayoutV2(body, pinV2)
			if c.Expected["inactive_boot_v2_layout"] {
				want := c.Vectors["v2"]
				if err != nil || gotV2.Links == nil || want.Canonical != string(body) || want.Digest != pinV2 {
					t.Fatalf("incumbent v2 layout changed: %v", err)
				}
			} else if !errors.Is(err, ErrPayload) {
				t.Fatalf("incumbent v2 acceptance changed: %v", err)
			}
			if _, err := decodeLockedRunnerLayoutV2(body, pinV3); !errors.Is(err, ErrPayload) {
				t.Fatal("v2 accepted a v3-domain digest")
			}
		})
	}
}

func TestLockedRunnerLayoutV3ScopedGrammar(t *testing.T) {
	const suffix = "/lib/node_modules/npm/node_modules/"
	for _, tc := range []struct{ node, scopes string }{
		{"node20", "@isaacs @npmcli @pkgjs @sigstore @tufjs"},
		{"node24", "@gar @isaacs @npmcli @sigstore @tufjs"},
	} {
		for _, scope := range strings.Fields(tc.scopes) {
			name := "externals/" + tc.node + suffix + scope + "/example/index.js"
			if !lockedV3Path(name) || lockedV2Path(name) {
				t.Fatalf("scope not isolated to v3: %s", name)
			}
		}
	}
	for _, name := range []string{
		"externals/node20" + suffix + "@gar/example/index.js",
		"externals/node24" + suffix + "@pkgjs/example/index.js",
		"externals/node20" + suffix + "@isaacs",
		"externals/node20" + suffix + "@isaacs/",
		"externals/node20" + suffix + "@unknown/example/index.js",
		"externals/node20" + suffix + "@npmcli/x/@tufjs/index.js",
		"externals/node20" + suffix + "@npmcli/x/../index.js",
		"externals/node20" + suffix + "@npmcli/x/./index.js",
		"externals/node20" + suffix + "@npmcli/x//index.js",
		"externals/node20" + suffix + "literal@npmcli/example/index.js",
		"externals/node20" + suffix + "@npmcli/x/ﬁle.js",
		"externals/node20" + suffix + "@npmcli/x\\file.js",
		"externals/node20" + suffix + "@npmcli/" + strings.Repeat("a", 241),
		"externals/node20" + suffix + "@npmcli/" + strings.Repeat("x/", 30) + "end",
		"externals/node22" + suffix + "@npmcli/example/index.js",
		"externals/Node20" + suffix + "@npmcli/example/index.js",
		"externals/node20/lib/node_modules/npm/@npmcli/example/index.js",
		"bin/ignored" + suffix + "@npmcli/example/index.js",
		"/externals/node20" + suffix + "@npmcli/example/index.js",
	} {
		if lockedV3Path(name) {
			t.Fatalf("accepted unsupported or ambiguous name %q", name)
		}
	}
}

func TestLockedRunnerLayoutV3CanonicalAndBounded(t *testing.T) {
	// Exact same synthetic graph accepted in both inactive layouts, but in
	// different digest domains. The wire never contains schema evidence.
	const pin = "f639e35a572be9a75ebc1b0b04b622dcfd74990c1e82d8f3da4aebbcde41c9d2"
	for _, bad := range []string{
		"", "null", lockedV2Golden + " ", lockedV2Golden + "{}",
		`{"version":"protected-runner-layout/v3",` + lockedV2Golden[1:],
		strings.Replace(lockedV2Golden, `"links":{`, `"links":{},"links":{`, 1),
		strings.Replace(lockedV2Golden, `"files":{`, `"Files":{`, 1),
		strings.Replace(lockedV2Golden, `"links":{`, `"Links":{`, 1),
		strings.Replace(lockedV2Golden, `"links":{`, `"links":{"`+lockedNPMLeaf+`":"../lib/node_modules/npm/bin/npm-cli.js",`, 1),
		`{"links":{},"files":` + lockedV1Golden + `}`,
		`{"files":` + lockedV1Golden + `,"links":null}`,
		`{"files":` + lockedV1Golden + `}`,
		`{"files":null,"links":{}}`,
		strings.Repeat(" ", lockedLayoutV3Bytes+1),
	} {
		digest := Hash([]byte(lockedLayoutV3Domain + bad))
		if _, err := decodeLockedRunnerLayoutV3([]byte(bad), digest); !errors.Is(err, ErrPayload) {
			preview := bad
			if len(preview) > 120 {
				preview = preview[:120]
			}
			t.Fatalf("matching digest allowed invalid wire %q", preview)
		}
	}
	for _, digest := range []string{"", strings.ToUpper(pin), strings.Repeat("0", 64), lockedV2Digest} {
		if _, err := decodeLockedRunnerLayoutV3([]byte(lockedV2Golden), digest); !errors.Is(err, ErrPayload) {
			t.Fatal("invalid expected digest allowed")
		}
	}
	one, err := decodeLockedRunnerLayoutV3([]byte(lockedV2Golden), pin)
	if err != nil {
		t.Fatal(err)
	}
	one.Files[lockedNPMFile] = strings.Repeat("8", 64)
	one.Links[lockedNPMLeaf] = "unsafe"
	two, err := decodeLockedRunnerLayoutV3([]byte(lockedV2Golden), pin)
	if err != nil || two.Files[lockedNPMFile] == one.Files[lockedNPMFile] || two.Links[lockedNPMLeaf] == one.Links[lockedNPMLeaf] {
		t.Fatalf("layout output retained aliases: %v", err)
	}
	for len(two.Files)+len(two.Links) <= lockedLayoutV3Leaves {
		two.Files[fmt.Sprintf("bin/extra-%05d", len(two.Files))] = two.Files[lockedNPMFile]
	}
	if two.valid() {
		t.Fatal("leaf bound not enforced")
	}
}

func TestLockedRunnerLayoutV3RejectsInventoriesEvenWithMatchingHash(t *testing.T) {
	const pin = "f639e35a572be9a75ebc1b0b04b622dcfd74990c1e82d8f3da4aebbcde41c9d2"
	for _, tc := range []struct {
		name string
		edit func(*lockedRunnerLayoutV3)
	}{
		{"regular and link same path", func(l *lockedRunnerLayoutV3) { l.Files[lockedNPMLeaf] = l.Files[lockedNPMFile] }},
		{"link path ancestor", func(l *lockedRunnerLayoutV3) { l.Files[lockedNPMLeaf+"/child"] = l.Files[lockedNPMFile] }},
		{"regular path ancestor", func(l *lockedRunnerLayoutV3) { l.Files["externals/node20/lib"] = l.Files[lockedNPMFile] }},
		{"unknown link leaf", func(l *lockedRunnerLayoutV3) { l.Links["externals/node24/bin/new"] = l.Links[lockedNPMLeaf] }},
		{"absolute link", func(l *lockedRunnerLayoutV3) { l.Links[lockedNPMLeaf] = "/opt/actions-runner/" + lockedNPMFile }},
		{"regular target has zero pin", func(l *lockedRunnerLayoutV3) { l.Files[lockedNPMFile] = strings.Repeat("0", 64) }},
		{"listener cannot be a link", func(l *lockedRunnerLayoutV3) { l.Links["bin/Runner.Listener"] = l.Links[lockedNPMLeaf] }},
		{"runner managed listener is required", func(l *lockedRunnerLayoutV3) { delete(l.Files, "bin/Runner.Listener.dll") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := decodeLockedRunnerLayoutV3([]byte(lockedV2Golden), pin)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(&l)
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeLockedRunnerLayoutV3(raw, Hash([]byte(lockedLayoutV3Domain+string(raw)))); !errors.Is(err, ErrPayload) {
				t.Fatal("matching digest accepted invalid layout")
			}
		})
	}
}

func TestLockedRunnerLayoutV3ClosedVendorLeaves(t *testing.T) {
	for _, node := range []string{"node20", "node24"} {
		for leaf, rel := range map[string]string{
			"corepack": "lib/node_modules/corepack/dist/corepack.js",
			"npm":      "lib/node_modules/npm/bin/npm-cli.js",
			"npx":      "lib/node_modules/npm/bin/npx-cli.js",
		} {
			link := "externals/" + node + "/bin/" + leaf
			want := "externals/" + node + "/" + rel
			got, ok := lockedV3LinkTarget(link, "../"+rel)
			if !ok || got != want {
				t.Fatalf("closed atom %s: %s", link, got)
			}
			if _, ok := lockedV3LinkTarget(link, ".././"+rel); ok {
				t.Fatalf("accepted a nonliteral link for %s", link)
			}
		}
	}
}
