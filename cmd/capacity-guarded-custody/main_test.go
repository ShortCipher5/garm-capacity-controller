package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func d(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func fixture(t *testing.T, role string) (input, record, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	r := record{"guarded-custody/v1", role, d("challenge"), d("domain"), d("policy"), d(role + "state"), d(role + "restore"), d(role + "leaf"), role == "owner"}
	raw, _ := json.Marshal(r)
	return input{raw, ed25519.Sign(priv, raw), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), d(string(der)), r.RoleLeaf}, r, priv
}
func TestVerifyPairedDeclarations(t *testing.T) {
	c, _, _ := fixture(t, "controller")
	o, r, k := fixture(t, "owner")
	v := func(a, b input) error { return check(a, b, d("challenge"), d("domain"), d("policy")) }
	if err := v(c, o); err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{"shared-signing-key", "shared-tls", "shared-state", "shared-restore", "cross-state-restore", "false-writer", "stale-challenge", "wrong-domain", "wrong-policy", "other-role", "reissued-leaf", "wrong-signer", "missing-signature", "modified-body", "duplicate-field", "unknown-field", "zero-id"} {
		t.Run(item, func(t *testing.T) {
			x := o
			r := r
			switch item {
			case "shared-signing-key":
				x.keyPin = c.keyPin
			case "shared-tls":
				r.RoleLeaf = c.leaf
				x.leaf = c.leaf
			case "shared-state":
				r.StateAuthority = d("controllerstate")
			case "shared-restore":
				r.RestoreAuthority = d("controllerrestore")
			case "cross-state-restore":
				r.StateAuthority = d("controllerrestore")
			case "false-writer":
				r.SoleNativeWriter = false
			case "stale-challenge":
				r.Challenge = d("old")
			case "wrong-domain":
				r.Domain = d("other")
			case "wrong-policy":
				r.Policy = d("other")
			case "other-role":
				r.Role = "controller"
			case "reissued-leaf":
				r.RoleLeaf = d("new")
			case "wrong-signer":
				x.pub = c.pub
			case "zero-id":
				r.StateAuthority = strings.Repeat("0", 64)
			}
			x.raw, _ = json.Marshal(r)
			if item == "duplicate-field" {
				x.raw = append([]byte(`{"role":"owner",`), x.raw[1:]...)
			}
			if item == "unknown-field" {
				x.raw = append([]byte(`{"extra":false,`), x.raw[1:]...)
			}
			x.sig = ed25519.Sign(k, x.raw)
			if item == "missing-signature" {
				x.sig = nil
			}
			if item == "modified-body" {
				x.raw = append(x.raw, ' ')
			}
			if v(c, x) == nil {
				t.Fatal("invalid pair accepted")
			}
		})
	}
}
