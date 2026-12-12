//go:build linux

package securefiles

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRootPublicRecordWalkFixtureRequiresProtectedInodes(t *testing.T) {
	// The private walk can be exercised without root using the fixture
	// owner's UID. The actual public entry point always walks from / as
	// UID 0; this test is not installed ownership or namespace proof.
	dir := t.TempDir()
	base := filepath.Join(dir, "etc")
	if err := os.Mkdir(base, 0755); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	write := func(name string, body []byte, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(base, name)
		if err := os.WriteFile(p, body, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("synthetic public record")
	write("record", data, 0444)
	write("writable", data, 0644)
	write("too-large", make([]byte, maxRootPublicRecordBytes+1), 0444)
	write("empty", nil, 0444)
	if err := os.Symlink("record", filepath.Join(base, "leaf-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("etc", filepath.Join(dir, "dir-link")); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid())
	read := func(parts []string, uid uint32) ([]byte, error) {
		return readPublicRecordAt(int(root.Fd()), parts, uid)
	}
	got, err := read([]string{"etc", "record"}, owner)
	if err != nil || !bytes.Equal(data, got) {
		t.Fatalf("protected fixture not readable: %v", err)
	}
	for name, parts := range map[string][]string{
		"leaf symlink": {"etc", "leaf-link"}, "directory symlink": {"dir-link", "record"},
		"writable leaf": {"etc", "writable"}, "empty": {"etc", "empty"}, "oversize": {"etc", "too-large"},
		"directory as leaf": {"etc"}, "parent traversal": {"etc", "..", "etc", "record"},
		"joined component": {"etc/record"}, "absolute component": {"/etc", "record"},
	} {
		t.Run(name, func(t *testing.T) {
			if b, err := read(parts, owner); b != nil || !errors.Is(err, ErrFile) {
				t.Fatal("unsafe public record was accepted")
			}
		})
	}
	if b, err := read([]string{"etc", "record"}, ^owner); b != nil || !errors.Is(err, ErrFile) {
		t.Fatal("wrong anchor owner was accepted")
	}
	if err := os.Chmod(base, 0775); err != nil {
		t.Fatal(err)
	}
	if b, err := read([]string{"etc", "record"}, owner); b != nil || !errors.Is(err, ErrFile) {
		t.Fatal("group-writable ancestor was accepted")
	}
	if b, err := Read(filepath.Join(base, "record"), maxRootPublicRecordBytes); b != nil || !errors.Is(err, ErrFile) {
		t.Fatal("service-owned secret reader was weakened to permit public records")
	}
}

func TestRootPublicRecordRejectsNonCanonicalOrUntrustedPathWithoutReading(t *testing.T) {
	for _, p := range []string{"", ".", "relative/record", "/", "/etc/../record", "/etc//record", "/etc/record\x00"} {
		if b, err := ReadRootPublicRecord(p); b != nil || !errors.Is(err, ErrFile) {
			t.Fatalf("invalid root path accepted: %q", p)
		}
	}
}

func TestPublicGenerationPublishRetainsExactOriginal(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	owner := uint32(os.Geteuid())
	path := []string{"terminal-1.json"}
	data := []byte("signed original release")
	for i := 0; i < 2; i++ {
		if err := publishPublicGenerationAt(int(f.Fd()), path, owner, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishPublicGenerationAt(int(f.Fd()), path, owner, []byte("different")); err == nil {
		t.Fatal("replaced original")
	}
	if err := publishPublicGenerationAt(int(f.Fd()), []string{"unsafe.json"}, ^owner, data); err == nil {
		t.Fatal("wrong directory owner")
	}
	got, err := readPublicRecordAt(int(f.Fd()), path, owner)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal(got, err)
	}
}
