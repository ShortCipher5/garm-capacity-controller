//go:build linux

package main

import (
	"strings"
	"testing"
)

func TestDecodeConfigurationRequiresPrivateExactListenerAndRoles(t *testing.T) {
	base := `{"listen":"127.0.0.1:9443","journal":"/journal/anchor.db","head_store":"/head/anchor.db","receipt_directory":"/journal/receipts","owner_spki_sha256":"owner","reader_spki_sha256":"reader"}`
	if _, err := decodeConfiguration([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(base, "127.0.0.1:9443", "0.0.0.0:9443", 1),
		strings.Replace(base, "127.0.0.1:9443", "localhost:9443", 1),
		strings.Replace(base, "127.0.0.1:9443", "[::]:9443", 1),
		strings.Replace(base, "127.0.0.1:9443", "127.0.0.1:0", 1),
		strings.Replace(base, "/head/anchor.db", "/journal/anchor.db", 1),
		strings.Replace(base, "/journal/receipts", "", 1),
		strings.Replace(base, `:"reader"`, `:"owner"`, 1),
		base + "{}",
		strings.Replace(base, `"receipt_directory"`, `"typo"`, 1),
	} {
		if _, err := decodeConfiguration([]byte(invalid)); err == nil {
			t.Fatalf("accepted invalid configuration: %s", invalid)
		}
	}
}
