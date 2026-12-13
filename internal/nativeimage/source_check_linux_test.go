//go:build linux

package nativeimage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCheckSourceRequiresExactCanonicalReviewedManifest(t *testing.T) {
	m := fixture()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	bad := fixture()
	delete(bad.Files, required[0])
	incomplete, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		raw  []byte
		pin  string
	}{
		{"no independent pin", raw, ""},
		{"different pin", raw, strings.Repeat("f", 64)},
		{"incomplete pin set", incomplete, bad.Digest()},
		{"noncanonical form", append(append([]byte{}, raw...), '\n'), m.Digest()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := checkSource(context.Background(), tt.raw, tt.pin, func(Manifest) error {
				t.Fatal("unreviewed or invalid manifest reached inventory inspection")
				return nil
			})
			if err != ErrImage || got != (SourceCheck{}) {
				t.Fatalf("expected refusal, got %+v, %v", got, err)
			}
		})
	}
}

func TestCheckSourceInventoryOnly(t *testing.T) {
	m := fixture()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	got, err := checkSource(ctx, raw, m.Digest(), func(input Manifest) error {
		if input.Digest() != m.Digest() {
			t.Fatal("inspector received a different manifest")
		}
		return nil
	})
	if err != nil || got != (SourceCheck{ManifestSHA256: m.Digest(), SourceInventoryMatched: true}) {
		t.Fatalf("expected inventory-only evidence, got %+v, %v", got, err)
	}
	got, err = checkSource(ctx, raw, m.Digest(), func(Manifest) error { return errors.New("candidate bytes differ") })
	if err != ErrImage || got != (SourceCheck{}) {
		t.Fatalf("expected inventory refusal, got %+v, %v", got, err)
	}
	got, err = checkSource(ctx, raw, m.Digest(), func(Manifest) error {
		cancel()
		return nil
	})
	if err != ErrImage || got != (SourceCheck{}) {
		t.Fatalf("expected cancelled inspection refusal, got %+v, %v", got, err)
	}
}

func dirCapsuleManifestFixture() Manifest {
	m := fixture()
	m.Version, m.IncusVersion, m.ZFSVersion = DirCapsuleVersion, "7.0.2", ""
	for _, file := range required {
		delete(m.Files, file)
	}
	for _, file := range dirRequired {
		m.Files[file] = File{SHA256: strings.Repeat("a", 64), Mode: 0555}
	}
	for _, name := range dirIncusStartupPrograms {
		m.Files["usr/bin/"+name] = File{SHA256: strings.Repeat("a", 64), Mode: 0555}
	}
	m.Files["usr/lib/os-release"] = File{SHA256: strings.Repeat("b", 64), Mode: 0444}
	for _, p := range dirRootIdentityPaths {
		m.Files[p] = File{SHA256: strings.Repeat("c", 64), Mode: 0444}
	}
	return m
}

func TestDirCapsuleManifestKeepsPinnedIncusSevenSeparateFromZFSRuntime(t *testing.T) {
	m := dirCapsuleManifestFixture()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeApprovedManifest(raw, m.Digest(), Manifest.validateDirCapsule); err != nil {
		t.Fatalf("disposable ext4 manifest rejected: %v", err)
	}
	if _, err := decodeApprovedManifest(raw, m.Digest(), Manifest.Validate); err == nil {
		t.Fatal("legacy launcher accepted a dir capsule manifest")
	}
	m.Files[DirCapsuleState+"/adopted-pool"] = File{SHA256: strings.Repeat("c", 64), Mode: 0444}
	if m.validateDirCapsule() == nil {
		t.Fatal("approved runtime would overlay unexpected contents at the allocation mount")
	}
}

func TestDirCapsuleManifestRequiresEveryIncusStartupProgram(t *testing.T) {
	// List the upstream commands independently so dropping one from the
	// implementation cannot also silently remove its regression.
	for _, name := range []string{"ip", "rsync", "setfattr", "tar", "unsquashfs", "xz"} {
		t.Run(name, func(t *testing.T) {
			m := dirCapsuleManifestFixture()
			delete(m.Files, "usr/bin/"+name)
			if err := m.validateDirCapsule(); !errors.Is(err, ErrImage) {
				t.Fatalf("missing mandatory %s was not rejected: %v", name, err)
			}
		})
	}
}

func TestDirCapsuleManifestOnlyCountsExecutablePathsInNativePATH(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		link string
		mode uint32
		ok   bool
	}{
		{name: "direct sbin", path: "sbin/tar", mode: 0555, ok: true},
		{name: "relative alias", path: "usr/sbin/tar", link: "../lib/capsule-tar", mode: 0555, ok: true},
		{name: "absolute alias", path: "bin/tar", link: "/usr/lib/capsule-tar", mode: 0555, ok: true},
		{name: "existing directory before dotdot", path: "bin/tar", link: "/usr/bin/../lib/capsule-tar", mode: 0555, ok: true},
		{name: "missing directory before dotdot", path: "usr/bin/tar", link: "../lib/absent/../capsule-tar", mode: 0555},
		{name: "nondirectory before dotdot", path: "usr/bin/tar", link: "../lib/capsule-tar/../capsule-tar", mode: 0555},
		{name: "trailing slash on regular file", path: "bin/tar", link: "/usr/lib/capsule-tar/", mode: 0555},
		{name: "nonexecutable target", path: "bin/tar", link: "/usr/lib/capsule-tar", mode: 0444},
		{name: "outside PATH", path: "opt/tar", mode: 0555},
		{name: "escaping alias", path: "bin/tar", link: "../../usr/lib/capsule-tar", mode: 0555},
		{name: "broken alias", path: "bin/tar", link: "/usr/lib/missing", mode: 0555},
		{name: "loop alias", path: "bin/tar", link: "tar", mode: 0555},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := dirCapsuleManifestFixture()
			delete(m.Files, "usr/bin/tar")
			entry := File{SHA256: strings.Repeat("a", 64), Mode: tc.mode}
			if tc.link == "" {
				m.Files[tc.path] = entry
			} else {
				m.Files["usr/lib/capsule-tar"] = entry
				m.Links[tc.path] = tc.link
			}
			err := m.validateDirCapsule()
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrImage) {
				t.Fatalf("expected accepted=%t, got %v", tc.ok, err)
			}
		})
	}
}

func TestDirCapsuleManifestFindsLaterExecutableAfterNonExecutablePATHEntry(t *testing.T) {
	m := dirCapsuleManifestFixture()
	m.Files["usr/sbin/tar"] = File{SHA256: strings.Repeat("d", 64), Mode: 0444}
	if err := m.validateDirCapsule(); err != nil {
		t.Fatalf("expected executable in later PATH directory, got %v", err)
	}
}

func TestBuildDirCapsuleReportsMissingStartupExecutable(t *testing.T) {
	m := dirCapsuleManifestFixture()
	delete(m.Files, "usr/bin/tar")
	_, err := BuildDirCapsule(context.Background(), Configuration{}, m)
	if !errors.Is(err, ErrImage) || !strings.Contains(err.Error(), "missing executable Incus startup helper tar") {
		t.Fatalf("expected classified missing helper, got %v", err)
	}
}

func TestBuildDirCapsuleRequiresDirectReadOnlyRootIdentityFiles(t *testing.T) {
	for _, path := range []string{"etc/group", "etc/passwd", "etc/nsswitch.conf"} {
		for _, variant := range []string{"missing", "executable", "alias"} {
			t.Run(path+"/"+variant, func(t *testing.T) {
				m := dirCapsuleManifestFixture()
				f := m.Files[path]
				delete(m.Files, path)
				switch variant {
				case "executable":
					f.Mode = 0555
					m.Files[path] = f
				case "alias":
					m.Files["etc/other"] = f
					m.Links[path] = "other"
				}
				_, err := BuildDirCapsule(context.Background(), Configuration{}, m)
				if !errors.Is(err, ErrImage) || !strings.Contains(err.Error(), "/"+path) {
					t.Fatalf("expected actionable refusal for %s, got %v", path, err)
				}
			})
		}
	}
}
