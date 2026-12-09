package protectedboot

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	lockedV1Golden = `{"bin/Runner.Listener":"1111111111111111111111111111111111111111111111111111111111111111","bin/Runner.Listener.dll":"2222222222222222222222222222222222222222222222222222222222222222","externals/node20/lib/node_modules/npm/bin/npm-cli.js":"3333333333333333333333333333333333333333333333333333333333333333"}`
	lockedV1Digest = "763833bec16ccfc28bc616bb19b06d66681b42b037a4049332b321f30c96b6ca"
	lockedV2Golden = `{"files":{"bin/Runner.Listener":"1111111111111111111111111111111111111111111111111111111111111111","bin/Runner.Listener.dll":"2222222222222222222222222222222222222222222222222222222222222222","externals/node20/lib/node_modules/npm/bin/npm-cli.js":"3333333333333333333333333333333333333333333333333333333333333333"},"links":{"externals/node20/bin/npm":"../lib/node_modules/npm/bin/npm-cli.js"}}`
	lockedV2Digest = "352390857c0a0e46a2991b228a267bb9eede685ac558b964945d822e0f241824"
	lockedNPMLeaf  = "externals/node20/bin/npm"
	lockedNPMFile  = "externals/node20/lib/node_modules/npm/bin/npm-cli.js"
)

func lockedLayoutFixture(t *testing.T) lockedRunnerLayoutV2 {
	t.Helper()
	x, err := decodeLockedRunnerLayoutV2([]byte(lockedV2Golden), lockedV2Digest)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestLockedRunnerLayoutV2Golden(t *testing.T) {
	if Hash([]byte(lockedV1Golden)) != lockedV1Digest ||
		Hash([]byte(lockedLayoutV2Domain+lockedV2Golden)) != lockedV2Digest {
		t.Fatal("canonical digest changed")
	}
	x := lockedLayoutFixture(t)
	reordered := lockedRunnerLayoutV2{
		Files: map[string]string{lockedNPMFile: x.Files[lockedNPMFile], "bin/Runner.Listener.dll": x.Files["bin/Runner.Listener.dll"], "bin/Runner.Listener": x.Files["bin/Runner.Listener"]},
		Links: map[string]string{lockedNPMLeaf: x.Links[lockedNPMLeaf]},
	}
	raw, err := json.Marshal(reordered)
	if err != nil || string(raw) != lockedV2Golden {
		t.Fatalf("non-canonical fixture: %v", err)
	}
	x.Files[lockedNPMFile] = strings.Repeat("4", 64)
	x.Links[lockedNPMLeaf] = "different"
	y := lockedLayoutFixture(t)
	if x.Files[lockedNPMFile] == y.Files[lockedNPMFile] || x.Links[lockedNPMLeaf] == y.Links[lockedNPMLeaf] {
		t.Fatal("decoder retained map aliases")
	}
}

func TestLockedRunnerLayoutV2KnownLeaves(t *testing.T) {
	x := lockedLayoutFixture(t)
	for _, node := range []string{"node20", "node24"} {
		for name, relative := range map[string]string{
			"corepack": "lib/node_modules/corepack/dist/corepack.js",
			"npm":      "lib/node_modules/npm/bin/npm-cli.js",
			"npx":      "lib/node_modules/npm/bin/npx-cli.js",
		} {
			parent := "externals/" + node
			x.Links[parent+"/bin/"+name] = "../" + relative
			x.Files[parent+"/"+relative] = x.Files[lockedNPMFile]
		}
	}
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	want := Hash([]byte(lockedLayoutV2Domain + string(raw)))
	y, err := decodeLockedRunnerLayoutV2(raw, want)
	if err != nil || len(y.Links) != 6 {
		t.Fatalf("closed inventory was not accepted: %v", err)
	}
}

func TestLockedRunnerLayoutV2Refusals(t *testing.T) {
	for _, tc := range []struct{ name, raw, expected string }{
		{"missing", "", lockedV2Digest},
		{"wrong expected digest", lockedV2Golden, strings.Repeat("c", 64)},
		{"v1 digest", lockedV2Golden, lockedV1Digest},
		{"v1 body", lockedV1Golden, Hash([]byte(lockedLayoutV2Domain + lockedV1Golden))},
		{"changed target hash", strings.Replace(lockedV2Golden, strings.Repeat("3", 64), strings.Repeat("4", 64), 1), lockedV2Digest},
		{"changed link bytes", strings.Replace(lockedV2Golden, "npm-cli.js\"}}", "npx-cli.js\"}}", 1), lockedV2Digest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := decodeLockedRunnerLayoutV2([]byte(tc.raw), tc.expected); !errors.Is(err, ErrPayload) || out.Files != nil || out.Links != nil {
				t.Fatal("returned layout for refused input")
			}
		})
	}
	for _, tc := range []struct{ name, raw string }{
		{"trailing space", lockedV2Golden + " "},
		{"additional value", lockedV2Golden + "{}"},
		{"case alias", strings.Replace(lockedV2Golden, `"files"`, `"Files"`, 1)},
		{"duplicate field", strings.Replace(lockedV2Golden, `"files":`, `"files":{},"files":`, 1)},
		{"duplicate same leaf", strings.Replace(lockedV2Golden, `"links":{`, `"links":{"`+lockedNPMLeaf+`":"../lib/node_modules/npm/bin/npm-cli.js",`, 1)},
		{"unknown field", `{"extra":null,` + lockedV2Golden[1:]},
		{"out of canonical order", `{"links":{"` + lockedNPMLeaf + `":"../lib/node_modules/npm/bin/npm-cli.js"},"files":` + lockedV1Golden + `}`},
		{"null links", `{"files":` + lockedV1Golden + `,"links":null}`},
		{"empty links", `{"files":` + lockedV1Golden + `,"links":{}}`},
		{"missing links", `{"files":` + lockedV1Golden + `}`},
		{"oversized", strings.Repeat(" ", lockedLayoutV2Bytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin := Hash([]byte(lockedLayoutV2Domain + tc.raw))
			if _, err := decodeLockedRunnerLayoutV2([]byte(tc.raw), pin); !errors.Is(err, ErrPayload) {
				t.Fatal("matching digest accepted invalid structure")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*lockedRunnerLayoutV2)
	}{
		{"missing ordinary target", func(x *lockedRunnerLayoutV2) { delete(x.Files, lockedNPMFile) }},
		{"empty target pin", func(x *lockedRunnerLayoutV2) { x.Files[lockedNPMFile] = "" }},
		{"zero target pin", func(x *lockedRunnerLayoutV2) { x.Files[lockedNPMFile] = strings.Repeat("0", 64) }},
		{"wrong target literal", func(x *lockedRunnerLayoutV2) { x.Links[lockedNPMLeaf] = "../lib/node_modules/npm/bin/npx-cli.js" }},
		{"equivalent nonliteral", func(x *lockedRunnerLayoutV2) { x.Links[lockedNPMLeaf] = "../lib/./node_modules/npm/bin/npm-cli.js" }},
		{"absolute", func(x *lockedRunnerLayoutV2) { x.Links[lockedNPMLeaf] = "/opt/actions-runner/" + lockedNPMFile }},
		{"escape", func(x *lockedRunnerLayoutV2) { x.Links[lockedNPMLeaf] = "../../../../tmp/elsewhere" }},
		{"other node tree", func(x *lockedRunnerLayoutV2) {
			x.Links[lockedNPMLeaf] = "../../node24/lib/node_modules/npm/bin/npm-cli.js"
		}},
		{"chain", func(x *lockedRunnerLayoutV2) { x.Links[lockedNPMLeaf] = "npx" }},
		{"ordinary-link overlap", func(x *lockedRunnerLayoutV2) { x.Files[lockedNPMLeaf] = x.Files[lockedNPMFile] }},
		{"link as parent", func(x *lockedRunnerLayoutV2) { x.Files[lockedNPMLeaf+"/child"] = x.Files[lockedNPMFile] }},
		{"regular as parent", func(x *lockedRunnerLayoutV2) { x.Files["externals/node20/lib"] = x.Files[lockedNPMFile] }},
		{"listener", func(x *lockedRunnerLayoutV2) { x.Links["bin/Runner.Listener"] = x.Links[lockedNPMLeaf] }},
		{"launch path", func(x *lockedRunnerLayoutV2) { x.Links["etc/garm-capacity/launch.json"] = x.Links[lockedNPMLeaf] }},
		{"unknown leaf", func(x *lockedRunnerLayoutV2) { x.Links["externals/node20/bin/node"] = x.Links[lockedNPMLeaf] }},
		{"currently unsupported scoped package", func(x *lockedRunnerLayoutV2) {
			x.Files["externals/node20/lib/node_modules/npm/node_modules/@scope/file"] = x.Files[lockedNPMFile]
		}},
		{"unsafe regular path", func(x *lockedRunnerLayoutV2) { x.Files["bin/../file"] = x.Files[lockedNPMFile] }},
		{"out of scope regular path", func(x *lockedRunnerLayoutV2) { x.Files["lib/file"] = x.Files[lockedNPMFile] }},
		{"missing managed listener", func(x *lockedRunnerLayoutV2) { delete(x.Files, "bin/Runner.Listener.dll") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := lockedLayoutFixture(t)
			tc.edit(&x)
			raw, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			pin := Hash([]byte(lockedLayoutV2Domain + string(raw)))
			if _, err = decodeLockedRunnerLayoutV2(raw, pin); !errors.Is(err, ErrPayload) {
				t.Fatal("matching digest accepted invalid layout")
			}
		})
	}
	t.Run("combined leaf bound", func(t *testing.T) {
		x := lockedLayoutFixture(t)
		for len(x.Files)+len(x.Links) <= lockedLayoutV2Leaves {
			x.Files[fmt.Sprintf("bin/pin-%05d", len(x.Files))] = x.Files[lockedNPMFile]
		}
		if x.valid() {
			t.Fatal("exceeded combined leaf bound")
		}
	})
}

func lockedDescriptorFixture(t *testing.T) lockedRunnerDescriptorV2 {
	t.Helper()
	layout := lockedLayoutFixture(t)
	return lockedRunnerDescriptorV2{
		ImageDescriptor: ImageDescriptor{
			InitSHA256: strings.Repeat("c", 64), LauncherSHA256: strings.Repeat("c", 64),
			BundleDigest: lockedV2Digest, RunnerRelease: "0.0.0", UID: 1001, GID: 1001, Files: layout.Files,
		},
		LayoutVersion: lockedLayoutV2Version, Links: layout.Links,
	}
}

func TestLockedRunnerDescriptorV2Contract(t *testing.T) {
	x := lockedDescriptorFixture(t)
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	one, err := decodeLockedRunnerDescriptorV2(raw, lockedV2Digest)
	if err != nil || one.LayoutVersion != lockedLayoutV2Version || one.BundleDigest != lockedV2Digest {
		t.Fatalf("valid wire descriptor rejected: %v", err)
	}
	one.Links[lockedNPMLeaf] = "different"
	one.Files[lockedNPMFile] = "different"
	two, err := decodeLockedRunnerDescriptorV2(raw, lockedV2Digest)
	if err != nil || two.Links[lockedNPMLeaf] != x.Links[lockedNPMLeaf] || two.Files[lockedNPMFile] != x.Files[lockedNPMFile] {
		t.Fatalf("descriptor retained map aliases: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*lockedRunnerDescriptorV2)
		want string
	}{
		{"no external digest", func(*lockedRunnerDescriptorV2) {}, ""},
		{"v1 digest", func(d *lockedRunnerDescriptorV2) { d.BundleDigest = lockedV1Digest }, lockedV1Digest},
		{"bad layout version", func(d *lockedRunnerDescriptorV2) { d.LayoutVersion = "protected-runner-layout/v3" }, lockedV2Digest},
		{"implicit layout", func(d *lockedRunnerDescriptorV2) { d.LayoutVersion = "" }, lockedV2Digest},
		{"missing links", func(d *lockedRunnerDescriptorV2) { d.Links = nil }, lockedV2Digest},
		{"distinct launcher", func(d *lockedRunnerDescriptorV2) { d.LauncherSHA256 = strings.Repeat("d", 64) }, lockedV2Digest},
		{"root UID", func(d *lockedRunnerDescriptorV2) { d.UID = 0 }, lockedV2Digest},
		{"zero init and launcher", func(d *lockedRunnerDescriptorV2) {
			d.InitSHA256 = strings.Repeat("0", 64)
			d.LauncherSHA256 = d.InitSHA256
		}, lockedV2Digest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := lockedDescriptorFixture(t)
			tc.edit(&x)
			raw, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			if out, err := decodeLockedRunnerDescriptorV2(raw, tc.want); !errors.Is(err, ErrPayload) || out.Files != nil || out.Links != nil {
				t.Fatal("returned descriptor for refused input")
			}
		})
	}
}

func TestLockedRunnerDescriptorV2DoesNotChangeV1(t *testing.T) {
	p := fixture(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if Hash(raw) != "b5dc235654ec56fa50e17da67a2598511d0ef603133fbac329117d83fe2bb609" {
		t.Fatalf("canonical v1 payload changed: %s", Hash(raw))
	}
	old, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{strings.Repeat("a", 64), strings.Repeat("b", 64), "11111111-1111-4111-8111-111111111111", strings.Repeat("e", 64), false}
	files, err := Materialize(old, binding)
	if err != nil || files[0].SHA256 != "2d7d3d65b1158b967911510788905a444fd9575912868d4fefe200b3c7935981" || files[1].SHA256 != "b4db545d878d2034c20b69bdbf348b60f35cfe5e8253d07dd7b39f4310fbd379" {
		t.Fatalf("canonical v1 materialized files changed: %s %s (%v)", files[0].SHA256, files[1].SHA256, err)
	}
	for _, tc := range []struct {
		name, raw string
	}{
		{"reported boot v2", strings.Replace(string(raw), Version, "protected-runner-boot/v2", 1)},
		{"foreign layout marker", strings.Replace(string(raw), `"image":{`, `"image":{"layout_version":"protected-runner-layout/v2",`, 1)},
		{"null links", strings.Replace(string(raw), `"image":{`, `"image":{"links":null,`, 1)},
		{"empty links", strings.Replace(string(raw), `"image":{`, `"image":{"links":{},`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode([]byte(tc.raw)); !errors.Is(err, ErrPayload) {
				t.Fatal("live v1 decoder accepted foreign fields or version")
			}
		})
	}
	image := lockedDescriptorFixture(t)
	v2raw, err := json.Marshal(struct {
		Version    string                   `json:"version"`
		RunnerName string                   `json:"runner_name"`
		Image      lockedRunnerDescriptorV2 `json:"image"`
		JIT        string                   `json:"jit"`
	}{"protected-runner-boot/v2", p.RunnerName, image, p.JIT})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(v2raw); !errors.Is(err, ErrPayload) {
		t.Fatal("live v1 decoder accepted full v2 envelope")
	}
	if ValidateDescriptor(image.ImageDescriptor) == nil {
		t.Fatal("v1 descriptor validator accepted v2 bundle digest")
	}
}
