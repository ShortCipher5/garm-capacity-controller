package sshinventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestPinnedInventorySignedMetricsAndLegacyHelper(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config, resolve, _ := inventoryTestServer(t, "", private)
	client, err := New(config, resolve)
	if err != nil {
		t.Fatal(err)
	}
	reading, err := client.ReadSignedMetrics(t.Context(), pub)
	if err != nil || reading.Load1Milli == nil || *reading.Load1Milli != 123 || reading.RootReadPerSecond != nil {
		t.Fatalf("signed metrics through the authenticated SSH channel: %+v (%v)", reading, err)
	}
	config, resolve, _ = inventoryTestServer(t, "", private)
	client, err = New(config, resolve)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadSignedMetrics(t.Context(), other); err == nil {
		t.Fatal("a valid SSH peer could sign with an unpinned OS signing role")
	}
	legacy, resolve, _ := server(t, "", false)
	client, err = New(legacy, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadSignedMetrics(t.Context(), pub); err == nil {
		t.Fatal("legacy agent became a signed source")
	}
}
