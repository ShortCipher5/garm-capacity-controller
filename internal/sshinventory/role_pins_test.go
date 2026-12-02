package sshinventory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func syntheticRoleSigner(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sign, fmt.Sprintf("%x", sha256.Sum256(der))
}

func TestRestrictedRolePinsFreezeBothKeys(t *testing.T) {
	host, serverPin := syntheticRoleSigner(t)
	dedicated, clientPin := syntheticRoleSigner(t)
	different, _ := syntheticRoleSigner(t)
	chosen := dedicated
	calls := 0
	config := Config{Address: "192.0.2.10", Port: 22, User: "inventory", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), CredentialRef: "reviewed"}
	ctx := context.Background()
	resolve := func(_ context.Context, ref string) (ssh.Signer, error) {
		calls++
		if ref != "reviewed" {
			t.Fatal("unexpected alias")
		}
		return chosen, nil
	}
	for _, p := range []RolePins{{clientPin, serverPin}, {serverPin, serverPin}, {serverPin, ""}, {serverPin, strings.ToUpper(clientPin)}} {
		if _, err := NewRolePinnedClient(config, resolve, p); err != ErrInventory {
			t.Fatal("invalid configured roles accepted")
		}
	}
	if calls != 0 {
		t.Fatal("consulted resolver with invalid configured roles")
	}
	client, err := NewRolePinnedClient(config, resolve, RolePins{serverPin, clientPin})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.resolve(ctx, "reviewed"); err != nil || !bytes.Equal(got.PublicKey().Marshal(), chosen.PublicKey().Marshal()) {
		t.Fatal("exact role signer rejected")
	}
	chosen = different
	// This exercises the actual transport guard: a changed resolver key fails
	// before dialing, so no connection is attempted in this test.
	if _, err := client.runFixed(ctx, "unused", ""); err != ErrInventory || calls != 2 {
		t.Fatalf("replacement key did not fail closed: %v", err)
	}
	if _, err := client.resolve(ctx, "different-alias"); err != ErrInventory || calls != 2 {
		t.Fatal("unexpected alias consulted resolver")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.resolve(canceled, "reviewed"); err != ErrInventory || calls != 2 {
		t.Fatal("canceled revision consulted resolver")
	}
}

type mutableRoleSigner struct {
	current ssh.Signer
}

func (s *mutableRoleSigner) PublicKey() ssh.PublicKey { return s.current.PublicKey() }
func (s *mutableRoleSigner) Sign(r io.Reader, d []byte) (*ssh.Signature, error) {
	return s.current.Sign(r, d)
}

func TestRestrictedRolePinsFreezeHandshakeAndRejectWrongSignature(t *testing.T) {
	host, serverPin := syntheticRoleSigner(t)
	wanted, clientPin := syntheticRoleSigner(t)
	substitute, _ := syntheticRoleSigner(t)
	delegate := &mutableRoleSigner{current: wanted}
	c, err := NewRolePinnedClient(Config{Address: "192.0.2.10", Port: 22, User: "inventory", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), CredentialRef: "fixed"},
		func(context.Context, string) (ssh.Signer, error) { return delegate, nil }, RolePins{serverPin, clientPin})
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := c.resolve(t.Context(), "fixed")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fixed.(ssh.AlgorithmSigner); ok {
		t.Fatal("plain signer gained algorithm options")
	}
	payload := []byte("synthetic handshake bytes")
	exact, err := fixed.Sign(rand.Reader, payload)
	if err != nil || wanted.PublicKey().Verify(payload, exact) != nil {
		t.Fatal("exact signature rejected")
	}
	delegate.current = substitute
	if !bytes.Equal(fixed.PublicKey().Marshal(), wanted.PublicKey().Marshal()) {
		t.Fatal("handshake key changed")
	}
	if sig, err := fixed.Sign(rand.Reader, payload); err != ErrInventory || sig != nil {
		t.Fatal("signature from wrong key escaped")
	}
}

func TestRestrictedRolePinsPreserveNegotiation(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wanted, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	aware := wanted.(ssh.AlgorithmSigner)
	limited, err := ssh.NewSignerWithAlgorithms(aware, []string{ssh.KeyAlgoRSASHA256})
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := roleSigner(limited, wanted.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	negotiated, ok := fixed.(ssh.MultiAlgorithmSigner)
	limited.Algorithms()[0] = ssh.KeyAlgoRSASHA512 // changing original advertisement cannot change the pin
	if !ok || len(negotiated.Algorithms()) != 1 || negotiated.Algorithms()[0] != ssh.KeyAlgoRSASHA256 {
		t.Fatal("negotiated algorithms changed")
	}
	negotiated.Algorithms()[0] = ssh.KeyAlgoRSASHA512
	if negotiated.Algorithms()[0] != ssh.KeyAlgoRSASHA256 {
		t.Fatal("published algorithm list was mutable")
	}
	limited.Algorithms()[0] = ssh.KeyAlgoRSASHA256
	if _, err := negotiated.SignWithAlgorithm(rand.Reader, []byte("synthetic"), ssh.KeyAlgoRSASHA256); err != nil {
		t.Fatal(err)
	}
	if sig, err := negotiated.SignWithAlgorithm(rand.Reader, []byte("synthetic"), ssh.KeyAlgoRSASHA512); err == nil || sig != nil {
		t.Fatal("widened negotiated signature algorithm")
	}
}
