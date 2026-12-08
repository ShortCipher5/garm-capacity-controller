package sshinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"io"

	"golang.org/x/crypto/ssh"
)

// RolePins pin both endpoints of one independently reviewed restricted SSH
// role. Digests are lowercase SHA-256 of canonical DER SPKI, not OpenSSH
// wire fingerprints. They are additional constraints, not credentials,
// boot linkage, policy verification or permission to run commands.
type RolePins struct {
	ServerSPKISHA256 string
	ClientSPKISHA256 string
}

// NewRolePinnedClient narrows the existing fixed-command transport. Deployment
// configuration must supply independently reviewed pins and the existing
// restricted key alias. A rotated client key cannot connect until reviewed
// again. There is no opt-in from a request and no fallback on mismatch.
func NewRolePinnedClient(config Config, resolve KeyResolver, pins RolePins) (*Client, error) {
	if !validRolePin(pins.ServerSPKISHA256) || !validRolePin(pins.ClientSPKISHA256) ||
		pins.ServerSPKISHA256 == pins.ClientSPKISHA256 {
		return nil, ErrInventory
	}
	client, err := New(config, resolve)
	if err != nil || !matchesRolePin(client.hostKey, pins.ServerSPKISHA256) {
		return nil, ErrInventory
	}
	client.resolve = func(ctx context.Context, ref string) (ssh.Signer, error) {
		if ctx == nil || ctx.Err() != nil || ref != config.CredentialRef {
			return nil, ErrInventory
		}
		signer, err := resolve(ctx, ref)
		if err != nil || signer == nil || ctx.Err() != nil {
			return nil, ErrInventory
		}
		key := signer.PublicKey()
		if !matchesRolePin(key, pins.ClientSPKISHA256) {
			return nil, ErrInventory
		}
		frozen, err := ssh.ParsePublicKey(bytes.Clone(key.Marshal()))
		if err != nil || !matchesRolePin(frozen, pins.ClientSPKISHA256) || ctx.Err() != nil {
			return nil, ErrInventory
		}
		return roleSigner(signer, frozen)
	}
	return client, nil
}

func validRolePin(pin string) bool {
	if len(pin) != sha256.Size*2 {
		return false
	}
	raw, err := hex.DecodeString(pin)
	return err == nil && pin == hex.EncodeToString(raw) && pin != "0000000000000000000000000000000000000000000000000000000000000000"
}

func matchesRolePin(key ssh.PublicKey, pin string) bool {
	// A certificate is not permitted as a raw role key, even if its contained
	// public key has the expected SPKI.
	if _, isCertificate := key.(*ssh.Certificate); isCertificate {
		return false
	}
	public, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	raw, err := x509.MarshalPKIXPublicKey(public.CryptoPublicKey())
	if err != nil {
		return false
	}
	digest := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(pin)) == 1
}

// The SSH package asks the signer for its public key again at handshake
// time. Never return the delegate's key; only the verified frozen key can
// authenticate. Also verify the signature before releasing it to SSH.
type frozenRoleSigner struct {
	delegate ssh.Signer
	key      ssh.PublicKey
}

func (s *frozenRoleSigner) PublicKey() ssh.PublicKey {
	// Its bytes already parsed and passed the pin. Do not expose the private
	// representation to an assertion to ssh.CryptoPublicKey.
	key, _ := ssh.ParsePublicKey(s.key.Marshal())
	return key
}

type privateAlgorithms struct{ ssh.MultiAlgorithmSigner }

func (s privateAlgorithms) Algorithms() []string {
	return append([]string(nil), s.MultiAlgorithmSigner.Algorithms()...)
}

func (s *frozenRoleSigner) validate(data []byte, signature *ssh.Signature, expected string, err error) (*ssh.Signature, error) {
	if err != nil || signature == nil {
		return nil, ErrInventory
	}
	result := &ssh.Signature{Format: signature.Format, Blob: bytes.Clone(signature.Blob), Rest: bytes.Clone(signature.Rest)}
	if (expected != "" && result.Format != expected) || s.key.Verify(data, result) != nil {
		return nil, ErrInventory
	}
	return result, nil
}

func (s *frozenRoleSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	signature, err := s.delegate.Sign(random, bytes.Clone(data))
	return s.validate(data, signature, s.key.Type(), err)
}

type frozenAlgorithmRoleSigner struct {
	*frozenRoleSigner
	algorithm ssh.AlgorithmSigner
}

func (s *frozenAlgorithmRoleSigner) SignWithAlgorithm(random io.Reader, data []byte, name string) (*ssh.Signature, error) {
	signature, err := s.algorithm.SignWithAlgorithm(random, bytes.Clone(data), name)
	return s.validate(data, signature, name, err)
}

func roleSigner(delegate ssh.Signer, key ssh.PublicKey) (ssh.Signer, error) {
	base := &frozenRoleSigner{delegate: delegate, key: key}
	algo, ok := delegate.(ssh.AlgorithmSigner)
	if !ok {
		return base, nil
	}
	aware := &frozenAlgorithmRoleSigner{frozenRoleSigner: base, algorithm: algo}
	advertised, ok := delegate.(ssh.MultiAlgorithmSigner)
	if !ok {
		return aware, nil
	}
	signer, err := ssh.NewSignerWithAlgorithms(aware, append([]string(nil), advertised.Algorithms()...))
	if err != nil {
		return nil, ErrInventory
	}
	return privateAlgorithms{signer}, nil
}
