//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparationKeyIsPrivateAndIndependent(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	terminal, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "preparation")
	c := config{PreparationSeedFile: path, Commissioning: &commissioningConfig{}, PoolScoped: true, Writer: writerConfig{ExpectedLineageID: strings.Repeat("a", 64)}}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("b", 63)} {
		write(s)
		if _, err := loadPreparationKey(c, false, terminal); err == nil {
			t.Fatal("malformed seed accepted")
		}
	}
	write(hex.EncodeToString(key.Seed()) + "\n")
	if got, err := loadPreparationKey(c, false, terminal); err != nil || !key.Equal(got) {
		t.Fatal("valid seed refused")
	}
	if _, err := loadPreparationKey(c, false, pub); err == nil {
		t.Fatal("terminal signer reused")
	}
	if _, err := loadPreparationKey(c, false, terminal, &x509.Certificate{PublicKey: pub}); err == nil {
		t.Fatal("transport signer reused")
	}
	bad := c
	bad.Writer.ExpectedLineageID = ""
	if _, err := loadPreparationKey(bad, false, terminal); err == nil {
		t.Fatal("unpinned writer lineage")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPreparationKey(c, false, terminal); err == nil {
		t.Fatal("public seed accepted")
	}
}
