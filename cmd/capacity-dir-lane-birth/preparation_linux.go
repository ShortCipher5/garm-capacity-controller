//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/lanebirth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func validLineage(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s && s != strings.Repeat("0", 64)
}

// The preparation signer has no network role. The commissioning listener
// never opens its seed and the Unix client never receives it.
func loadPreparationKey(c config, live bool, terminal ed25519.PublicKey, roles ...*x509.Certificate) (ed25519.PrivateKey, error) {
	path := c.PreparationSeedFile
	if !c.PoolScoped || c.Commissioning == nil || !validLineage(c.Writer.ExpectedLineageID) || live && managedgarm.ValidateSupervisorFilePath(path) != nil {
		return nil, lanebirth.ErrHeld
	}
	raw, err := securefiles.Read(path, ed25519.SeedSize*2+1)
	if err != nil {
		return nil, lanebirth.ErrHeld
	}
	defer clear(raw)
	text := bytes.TrimSuffix(raw, []byte("\n"))
	if len(text) != ed25519.SeedSize*2 || bytes.IndexFunc(text, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') }) >= 0 {
		return nil, lanebirth.ErrHeld
	}
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	if _, err := hex.Decode(seed[:], text); err != nil || seed == [ed25519.SeedSize]byte{} {
		return nil, lanebirth.ErrHeld
	}
	private := ed25519.NewKeyFromSeed(seed[:])
	pub := private.Public().(ed25519.PublicKey)
	if pub.Equal(terminal) {
		clear(private)
		return nil, lanebirth.ErrHeld
	}
	for _, role := range roles {
		if role == nil || pub.Equal(role.PublicKey) {
			clear(private)
			return nil, lanebirth.ErrHeld
		}
	}
	return private, nil
}
