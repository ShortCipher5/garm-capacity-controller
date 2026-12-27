package certhealth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type Producer struct {
	Inventory Inventory         `json:"inventory"`
	Files     map[string]string `json:"files"`
	SeedFile  string            `json:"seed_file"`
	Directory string            `json:"directory"`
}

func readPublic(path string) (*x509.Certificate, string) {
	if path == "" {
		return nil, "missing"
	}
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil, "missing"
		}
		return nil, "unreadable"
	}
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, "invalid"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.NotAfter.After(cert.NotBefore) {
		return nil, "invalid"
	}
	return cert, "observed"
}

func (p Producer) collect(now time.Time) (report, error) {
	r := report{Schema: schema, Source: p.Inventory.Source, Observed: now}
	certs := map[string]*x509.Certificate{}
	for _, role := range p.Inventory.Required {
		cert, status := readPublic(p.Files[role.Name])
		certs[role.Name] = cert
		r.Entries = append(r.Entries, observation{Role: role, Reading: status})
	}
	for name := range p.Files {
		if _, ok := certs[name]; !ok {
			return report{}, errConfig
		}
	}
	for i := range r.Entries {
		e := &r.Entries[i]
		leaf, parent := certs[e.Role.Name], certs[e.Role.Issuer]
		if leaf == nil {
			continue
		}
		e.From, e.Until = leaf.NotBefore.UTC(), leaf.NotAfter.UTC()
		switch {
		case parent == nil:
			e.Link = "unavailable"
		case !bytes.Equal(leaf.RawIssuer, parent.RawSubject) || leaf.CheckSignatureFrom(parent) != nil:
			e.Link = "invalid"
		default:
			e.Link = "verified"
		}
	}
	sort.Slice(r.Entries, func(i, j int) bool { return r.Entries[i].Role.Name < r.Entries[j].Role.Name })
	return r, nil
}

type Warning struct {
	Link   string    `json:"issuer_status,omitempty"`
	Role   Role      `json:"role"`
	Status string    `json:"status"`
	Until  time.Time `json:"expires_at,omitzero"`
}

func (r report) warnings(before time.Duration) map[string]Warning {
	out := map[string]Warning{}
	for _, e := range r.Entries {
		status := e.status(r.Observed, before)
		if status != "current" || e.Link != "verified" {
			out[e.Role.Name] = Warning{e.Link, e.Role, status, e.Until}
		}
	}
	return out
}

// The previous verified report is also the timer's deduplication state.
// A changed interval or a newly failing role generates another warning.
func (p Producer) Publish(now time.Time, before time.Duration) ([]Warning, error) {
	if !p.Inventory.valid() || !filepath.IsAbs(p.Directory) || !filepath.IsAbs(p.SeedFile) || before < time.Second || before%time.Second != 0 || before > 365*24*time.Hour {
		return nil, errConfig
	}
	dir, err := os.Open(p.Directory)
	if err != nil {
		return nil, errConfig
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errConfig
	}
	raw, err := securefiles.Read(p.SeedFile, 128)
	if err != nil {
		return nil, errConfig
	}
	defer clear(raw)
	seed := make([]byte, ed25519.SeedSize)
	if len(bytes.TrimSpace(raw)) != hex.EncodedLen(len(seed)) {
		return nil, errConfig
	}
	_, err = hex.Decode(seed, bytes.TrimSpace(raw))
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize || bytes.Equal(seed, make([]byte, len(seed))) {
		return nil, errConfig
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	target := filepath.Join(p.Directory, filename)
	previous := map[string]Warning{}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		b, err := securefiles.Read(target, 1<<20)
		old, valid := verify(b, key.Public().(ed25519.PublicKey), p.Inventory.Source)
		if err != nil || !valid || old.Observed.After(now) {
			return nil, errConfig
		}
		previous = old.warnings(time.Duration(old.WarningSeconds) * time.Second)
	}
	r, err := p.collect(now)
	r.WarningSeconds = int64(before / time.Second)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(signed{Report: r, Signature: hex.EncodeToString(ed25519.Sign(key, r.payload()))})
	if err != nil || len(b) > 1<<20 {
		return nil, errConfig
	}
	temp, err := os.CreateTemp(p.Directory, ".report-*")
	if err != nil {
		return nil, errConfig
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(b)
	if err == nil {
		err = temp.Sync()
	}
	closeErr := temp.Close()
	if err != nil || closeErr != nil || os.Rename(temp.Name(), target) != nil || dir.Sync() != nil {
		return nil, errConfig
	}
	changes := []Warning{}
	current := r.warnings(before)
	for _, e := range r.Entries {
		if w, ok := current[e.Role.Name]; ok && previous[e.Role.Name] != w {
			changes = append(changes, w)
		}
	}
	return changes, nil
}
