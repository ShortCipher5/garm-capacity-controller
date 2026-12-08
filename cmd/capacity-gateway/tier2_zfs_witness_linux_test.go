//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestTier2ZFSWitnessAuthoritativeExchangeAndStrictPins(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()

	// Create CA, server cert, and client cert for loopback mTLS.
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zfs-witness-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	srvTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "zfs-witness.local"},
		DNSNames: []string{"zfs-witness.local"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, caCert, srvPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, _ := x509.ParseCertificate(srvDER)
	srvSPKI := sha256.Sum256(srvCert.RawSubjectPublicKeyInfo)

	cliPub, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	cliTpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "gateway-zfs-reader"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTpl, caCert, cliPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}

	writePEM := func(name, blockType string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cliKeyDER, _ := x509.MarshalPKCS8PrivateKey(cliPriv)
	caFile := writePEM("ca.pem", "CERTIFICATE", caDER)
	cliCertFile := writePEM("cli.pem", "CERTIFICATE", cliDER)
	cliKeyFile := writePEM("cli.key", "PRIVATE KEY", cliKeyDER)

	// Witness signing key.
	witPub, witPriv, _ := ed25519.GenerateKey(rand.Reader)
	witKeyFile := filepath.Join(dir, "witness.pub")
	if err := os.WriteFile(witKeyFile, witPub, 0600); err != nil {
		t.Fatal(err)
	}
	witKeySum := sha256.Sum256(witPub)

	// Fake authoritative read-only witness server signing the exact challenge.
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != tier2ZFSWitnessPath || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var ch incussetup.Tier2StorageChallenge
		if json.NewDecoder(r.Body).Decode(&ch) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		stmt := incussetup.Tier2StorageStatement{
			Challenge:      ch,
			ObservedUnixMS: time.Now().UnixMilli(),
			Inventory: incussetup.Tier2StorageInventory{
				Tools: "present", Module: "loaded", Imported: "complete", Importables: "clear",
				Pools: []incussetup.Tier2ZFSObservedPool{{
					Name: "tank", GUID: "1234567890123456789", Health: "ONLINE", DatasetsComplete: true,
					Datasets: []incussetup.Tier2ZFSObservedDataset{{
						Name: "tank/incus", GUID: "9876543210987654321", Kind: "filesystem",
					}},
				}},
			},
		}
		env := incussetup.Tier2StorageEnvelope{
			Statement: stmt,
			Signature: ed25519.Sign(witPriv, stmt.SigningBytes()),
		}
		raw, _ := json.Marshal(env)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvPriv}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	ts.StartTLS()
	defer ts.Close()

	baseCfg := tier2ZFSWitnessConfig{
		Endpoint:        ts.URL,
		ServerName:      "zfs-witness.local",
		ServerKeySHA256: hex.EncodeToString(srvSPKI[:]),
		TLS:             securefiles.TLSFiles{CA: caFile, Certificate: cliCertFile, Key: cliKeyFile},
		PublicKeyFile:   witKeyFile,
		PublicKeySHA256: hex.EncodeToString(witKeySum[:]),
		ExpiresAt:       now.Add(time.Hour),
	}
	validIntent := &incussetup.Tier2StorageIntent{
		Driver: "zfs", IncusPool: "default", ZPool: "tank", ZPoolGUID: "1234567890123456789",
		Dataset: "tank/incus", DatasetGUID: "9876543210987654321",
	}

	// Valid authoritative witness config succeeds and executes real TLS 1.3 exchange.
	witness, intent, err := newTier2ZFSWitness(incusSetupEntry{
		StoragePreflightDriver: "zfs",
		StorageIntent:          validIntent,
		ZFSWitness:             &baseCfg,
	})
	if err != nil || witness == nil || intent != *validIntent {
		t.Fatalf("newTier2ZFSWitness failed: %v", err)
	}
	rawReply, err := witness.Observe(ctx, incussetup.Tier2StorageChallenge{
		Protocol: incussetup.Tier2StorageObservationProtocol, TargetID: "zfs-1",
	})
	if err != nil || len(rawReply) == 0 {
		t.Fatalf("witness.Observe failed: %v", err)
	}

	// Name-only ZFS intent without physical GUIDs must be rejected.
	if _, _, err := newTier2ZFSWitness(incusSetupEntry{
		StoragePreflightDriver: "zfs",
		StorageIntent:          &incussetup.Tier2StorageIntent{Driver: "zfs", IncusPool: "default", ZPool: "tank", Dataset: "tank/incus"},
		ZFSWitness:             &baseCfg,
	}); err == nil {
		t.Fatal("accepted name-only ZFS intent without GUIDs")
	}

	// Non-loopback witness endpoint must be rejected.
	nonLoopback := baseCfg
	nonLoopback.Endpoint = "https://10.0.0.5:8443"
	if _, _, err := newTier2ZFSWitness(incusSetupEntry{
		StoragePreflightDriver: "zfs",
		ZFSWitness:             &nonLoopback,
	}); err == nil {
		t.Fatal("accepted non-loopback ZFS witness endpoint")
	}

	// Combining ZFS witness with passive probe or dir driver must be rejected.
	if _, _, err := newTier2ZFSWitness(incusSetupEntry{
		StoragePreflightDriver: "dir",
		ZFSWitness:             &baseCfg,
	}); err == nil {
		t.Fatal("accepted ZFS witness on dir driver")
	}
}
