package incusapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestStockCredentialRetainsLoadedIdentity(t *testing.T) {
	dir := t.TempDir()
	files := securefiles.TLSFiles{
		CA: filepath.Join(dir, "ca.pem"), Certificate: filepath.Join(dir, "client.pem"),
		Key: filepath.Join(dir, "key.pem"),
	}
	write := func(path, kind string, der []byte) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fixture := func() [sha256.Size]byte {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(keyDER)
		write(files.CA, "CERTIFICATE", der)
		write(files.Certificate, "CERTIFICATE", der)
		write(files.Key, "PRIVATE KEY", keyDER)
		spki, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(spki)
	}

	first := fixture()
	client, err := NewStockClientFromTLSFiles("https://localhost:8443", "default", files)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	next := fixture()
	if first == next || client.stockCredential == nil || client.stockCredential.spki != first {
		t.Fatal("retained client key identity did not stay bound to construction")
	}
	config, err := securefiles.LoadTLS(files)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := New("https://localhost:8443", "default", config)
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	if ordinary.stockCredential != nil {
		t.Fatal("ordinary client gained stock evidence despite not opting in")
	}
}

func TestStockCredentialRefusesDynamicOrAmbiguousSelection(t *testing.T) {
	for _, config := range []*tls.Config{
		nil,
		{},
		{Certificates: make([]tls.Certificate, 2)},
		{
			Certificates: make([]tls.Certificate, 1),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				t.Fatal("untrusted selector was called")
				return nil, nil
			},
		},
	} {
		if _, err := freezeOwnedStockCredential(config); err != ErrConfiguration {
			t.Fatalf("got %v, want configuration refusal", err)
		}
	}
}
