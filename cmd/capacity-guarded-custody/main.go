// capacity-guarded-custody checks independently signed installation declarations.
// Its output is diagnostic only; it is not accepted by admission or dispatch.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

type record struct {
	Protocol         string `json:"protocol"`
	Role             string `json:"role"`
	Challenge        string `json:"challenge"`
	Domain           string `json:"domain"`
	Policy           string `json:"policy"`
	StateAuthority   string `json:"state_authority"`
	RestoreAuthority string `json:"restore_authority"`
	RoleLeaf         string `json:"role_leaf"`
	SoleNativeWriter bool   `json:"sole_native_writer"`
}
type input struct {
	raw, sig, pub []byte
	keyPin, leaf  string
}

func hash(v string) bool {
	b, err := hex.DecodeString(v)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == v && !bytes.Equal(b, make([]byte, 32))
}
func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("input unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("input not bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("input too large")
	}
	return b, nil
}
func verify(in input, role, challenge, domain, policy string) (record, error) {
	fail := errors.New(role + ": invalid record, signature, or pin")
	var r record
	block, rest := pem.Decode(in.pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return r, fail
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return r, fail
	}
	pub, ok := k.(ed25519.PublicKey)
	fingerprint := sha256.Sum256(block.Bytes)
	if !ok || hex.EncodeToString(fingerprint[:]) != in.keyPin || !ed25519.Verify(pub, in.raw, in.sig) {
		return r, fail
	}
	if json.Unmarshal(in.raw, &r) != nil {
		return r, fail
	}
	canonical, _ := json.Marshal(r)
	if !bytes.Equal(in.raw, canonical) || r.Protocol != "guarded-custody/v1" || r.Role != role || r.Challenge != challenge || r.Domain != domain || r.Policy != policy || r.RoleLeaf != in.leaf || !hash(r.StateAuthority) || !hash(r.RestoreAuthority) || r.SoleNativeWriter != (role == "owner") {
		return record{}, fail
	}
	return r, nil
}
func check(controller, owner input, challenge, domain, policy string) error {
	for _, v := range []string{controller.keyPin, owner.keyPin, controller.leaf, owner.leaf, challenge, domain, policy} {
		if !hash(v) {
			return errors.New("missing or invalid pinned input")
		}
	}
	if controller.keyPin == owner.keyPin || controller.leaf == owner.leaf {
		return errors.New("shared role or signing identity")
	}
	c, err := verify(controller, "controller", challenge, domain, policy)
	if err != nil {
		return err
	}
	o, err := verify(owner, "owner", challenge, domain, policy)
	if err != nil {
		return err
	}
	for _, a := range []string{c.StateAuthority, c.RestoreAuthority} {
		if a == o.StateAuthority || a == o.RestoreAuthority {
			return errors.New("overlapping declared custody authorities")
		}
	}
	return nil
}
func run() error {
	var c, o input
	var challenge, domain, policy string
	flag.StringVar(&challenge, "challenge", "", "fresh verifier-generated challenge (64 lowercase hex)")
	flag.StringVar(&domain, "domain", "", "pinned enrolled domain digest")
	flag.StringVar(&policy, "policy", "", "pinned active policy digest")
	type roleFiles struct {
		role             string
		in               *input
		record, sig, pub string
	}
	files := []roleFiles{{role: "controller", in: &c}, {role: "owner", in: &o}}
	for i := range files {
		p := &files[i]
		prefix := p.role + "-"
		flag.StringVar(&p.record, prefix+"record", "", "canonical signed JSON")
		flag.StringVar(&p.sig, prefix+"signature", "", "raw Ed25519 signature")
		flag.StringVar(&p.pub, prefix+"public-key", "", "PEM public key")
		flag.StringVar(&p.in.keyPin, prefix+"signer-pin", "", "independently pinned SHA256 SPKI")
		flag.StringVar(&p.in.leaf, prefix+"leaf", "", "enrolled role TLS certificate SHA256")
	}
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	for _, p := range files {
		var err error
		if p.in.raw, err = read(p.record, 4096); err != nil {
			return err
		}
		if p.in.sig, err = read(p.sig, ed25519.SignatureSize); err != nil {
			return err
		}
		if p.in.pub, err = read(p.pub, 2048); err != nil {
			return err
		}
	}
	if err := check(c, o, challenge, domain, policy); err != nil {
		return err
	}
	fmt.Println(`{"state":"paired_signed_declarations_verified","installed_topology_qualified":false,"activation_authorized":false}`)
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
