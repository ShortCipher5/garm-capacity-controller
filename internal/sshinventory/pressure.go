package sshinventory

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"time"

	"golang.org/x/crypto/ssh"
)

// PressureUser is separate from the legacy garm-inventory account.
const PressureUser = "garm-pressure"
const pressureCommand = "garm-host-pressure-v1"

// PressureOptIn must come from independently reviewed deployment configuration.
// It does not attest the host's SSH policy, procfs view, enrollment, or boot.
type PressureOptIn struct {
	Enabled bool
	Target  Config
	Pins    RolePins
}

// PressureClient performs only the fixed pressure request. It is not a legacy
// inventory client, and exposing it does not enable a live consumer.
type PressureClient struct {
	client *Client
	pins   RolePins
}

func NewPressureClient(config PressureOptIn, resolve KeyResolver) (*PressureClient, error) {
	if !config.Enabled || config.Target.User != PressureUser {
		return nil, ErrInventory
	}
	client, err := NewRolePinnedClient(config.Target, resolve, config.Pins)
	if err != nil {
		return nil, ErrInventory
	}
	return &PressureClient{client: client, pins: config.Pins}, nil
}

// PressureResponse is just bounded wire data and the two public-key SPKI
// digests observed in its authenticated transport. It is not host provenance.
type PressureResponse struct {
	Wire     []byte
	Observed RolePins
}

func (c *PressureClient) ReadPressure(ctx context.Context) (PressureResponse, error) {
	if c == nil || c.client == nil || ctx == nil {
		return PressureResponse{}, ErrInventory
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var observed RolePins
	wire, err := c.client.runFixedObserved(ctx, pressureCommand, "", &observed)
	if err != nil || ctx.Err() != nil || observed != c.pins {
		return PressureResponse{}, ErrInventory
	}
	return PressureResponse{Wire: wire, Observed: observed}, nil
}

func observedRolePin(key ssh.PublicKey) string {
	if _, certificate := key.(*ssh.Certificate); certificate {
		return ""
	}
	public, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return ""
	}
	raw, err := x509.MarshalPKIXPublicKey(public.CryptoPublicKey())
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

type observedPressureSigner struct {
	ssh.Signer
	used *bool
}

func (s *observedPressureSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	out, err := s.Signer.Sign(random, data)
	if err == nil && out != nil {
		*s.used = true
	}
	return out, err
}

type observedPressureAlgorithmSigner struct {
	*observedPressureSigner
	algorithm ssh.AlgorithmSigner
}

func (s *observedPressureAlgorithmSigner) SignWithAlgorithm(random io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	out, err := s.algorithm.SignWithAlgorithm(random, data, algorithm)
	if err == nil && out != nil {
		*s.used = true
	}
	return out, err
}

// Even a pinned SSH server could accept the initial "none" handshake. Evidence
// requires the sole frozen client signer to have signed before authentication
// completes. Preserve existing algorithm negotiation.
func observePressureSigner(s ssh.Signer, used *bool) (ssh.Signer, bool) {
	base := &observedPressureSigner{Signer: s, used: used}
	a, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return base, true
	}
	aware := &observedPressureAlgorithmSigner{observedPressureSigner: base, algorithm: a}
	m, ok := s.(ssh.MultiAlgorithmSigner)
	if !ok {
		return aware, true
	}
	out, err := ssh.NewSignerWithAlgorithms(aware, append([]string(nil), m.Algorithms()...))
	return out, err == nil
}
