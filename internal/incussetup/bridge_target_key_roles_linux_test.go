//go:build linux

package incussetup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestBridgeTargetOwnerRequiresDistinctLocalAndPinnedPeerKeyRoles(t *testing.T) {
	server, _ := bridgeTargetFixtureCert(t, x509.ExtKeyUsageServerAuth)
	serverKey := server.PrivateKey.(ed25519.PrivateKey)
	witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	approval := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize))
	dedicated := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	pub := func(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }
	clientLeaf := func(key ed25519.PrivateKey) (*x509.Certificate, string) {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub(key), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf, bridgeWitnessDigest(der)
	}
	good, goodPin := clientLeaf(dedicated)
	verify, err := bridgeTargetOwnerKeyRoles(server, pub(witness), pub(approval), goodPin)
	if err != nil || verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{good}}) != nil {
		t.Fatal("distinct TLS, witness and approval keys were not admitted", err)
	}
	for _, pair := range [][2]ed25519.PublicKey{{pub(serverKey), pub(approval)}, {pub(witness), pub(serverKey)}, {pub(witness), pub(witness)}} {
		if f, err := bridgeTargetOwnerKeyRoles(server, pair[0], pair[1], goodPin); err == nil || f != nil {
			t.Fatal("reused local role key admitted")
		}
	}
	for _, key := range []ed25519.PrivateKey{serverKey, witness, approval} {
		leaf, pin := clientLeaf(key)
		f, err := bridgeTargetOwnerKeyRoles(server, pub(witness), pub(approval), pin)
		if err != nil {
			t.Fatal("pin alone should not require an unavailable peer key", err)
		}
		if f(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}) == nil {
			t.Fatal("exactly pinned client leaf with recycled role key was admitted")
		}
		if f(tls.ConnectionState{PeerCertificates: []*x509.Certificate{good}}) == nil {
			t.Fatal("role separation bypassed exact leaf pin")
		}
	}
}
