package incusapi

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// NewStockClientFromTLSFiles is an opt-in constructor for the retained stock
// client owner. Use it instead of loading these files and calling New, never
// alongside that client as evidence of its credential. It does not dial.
func NewStockClientFromTLSFiles(endpoint, project string, files securefiles.TLSFiles) (*Client, error) {
	// LoadTLS decodes freshly owned certs, signer and CA pool from bounded,
	// owner-only files. Do not accept a caller-owned config or expose this
	// config: Clone shares certificates and signer objects with its source.
	config, err := securefiles.LoadTLS(files)
	if err != nil {
		return nil, err
	}
	frozen, err := freezeOwnedStockCredential(config)
	if err != nil {
		return nil, err
	}
	client, err := New(endpoint, project, config)
	if err != nil {
		return nil, err
	}
	client.stockCredential = &frozen
	return client, nil
}

// freezeOwnedStockCredential must receive an exclusively owned loader result.
// It does not make arbitrary callback-backed or shared signers immutable.
func freezeOwnedStockCredential(config *tls.Config) (frozenStockCredential, error) {
	if config == nil || config.GetClientCertificate != nil || len(config.Certificates) != 1 {
		return frozenStockCredential{}, ErrConfiguration
	}
	pair := &config.Certificates[0]
	if len(pair.Certificate) == 0 {
		return frozenStockCredential{}, ErrConfiguration
	}
	// Secure loader has already checked that the signer matches the leaf.
	// Finalize RSA precomputation before sharing the key with any handshake.
	switch key := pair.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if key == nil {
			return frozenStockCredential{}, ErrConfiguration
		}
		key.Precompute()
	case *ecdsa.PrivateKey:
		if key == nil {
			return frozenStockCredential{}, ErrConfiguration
		}
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return frozenStockCredential{}, ErrConfiguration
		}
	default:
		return frozenStockCredential{}, ErrConfiguration
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return frozenStockCredential{}, ErrConfiguration
	}
	return frozenStockCredential{spki: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}, nil
}
