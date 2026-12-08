//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestDirAcceptanceCommandRequiresProtectedInputAndIsExclusive(t *testing.T) {
	var out bytes.Buffer
	root := testsupport.ProtectedTempDir(t)
	path := filepath.Join(root, "review.json")
	raw := []byte(`{"allocation":{},"paths":{},"policy":{},"incusd":"","launcher":"","runner_image":"","image_byte_limit":0}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check-dir-acceptance", path, "--domain-dir", filepath.Join(root, "daemon")}, &out); !errors.Is(err, errOwner) {
		t.Fatalf("acceptance check combined with startup: %v", err)
	}
	if err := run([]string{"--check-dir-acceptance", path}, &out); !errors.Is(err, errDirAcceptance) {
		t.Fatalf("unprotected review was accepted: %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("failed preflight returned eligibility")
	}
	if err := run([]string{"--check-dir-acceptance", filepath.Join(root, "missing")}, io.Discard); !errors.Is(err, errDirAcceptance) {
		t.Fatalf("missing review was accepted: %v", err)
	}
}
