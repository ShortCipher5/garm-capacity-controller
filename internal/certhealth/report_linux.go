// Package certhealth projects public validity intervals from an independently
// signed local inventory. No certificate or signing key reaches the dashboard.
package certhealth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const schema = "garm-certificate-health/v1"
const filename = "certificate-health.v1.json"

var alias = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
var errConfig = errors.New("invalid certificate health configuration")

type Role struct {
	Name    string `json:"name"`
	Service string `json:"service"`
	Issuer  string `json:"issuer"`
}

type Inventory struct {
	Source   string `json:"source"`
	Required []Role `json:"required"`
}

func (p Inventory) valid() bool {
	if !alias.MatchString(p.Source) || len(p.Required) == 0 || len(p.Required) > 512 {
		return false
	}
	parents := map[string]string{}
	for _, r := range p.Required {
		if !alias.MatchString(r.Name) || !alias.MatchString(r.Service) || !alias.MatchString(r.Issuer) || parents[r.Name] != "" {
			return false
		}
		parents[r.Name] = r.Issuer
	}
	for name := range parents {
		for depth := 0; ; depth++ {
			if name == "" || depth > 16 {
				return false
			}
			if name == parents[name] {
				break
			}
			name = parents[name]
		}
	}
	return true
}

type observation struct {
	Link    string    `json:"issuer_status,omitempty"`
	Role    Role      `json:"role"`
	Reading string    `json:"reading"`
	From    time.Time `json:"valid_from,omitzero"`
	Until   time.Time `json:"expires_at,omitzero"`
}
type report struct {
	Schema         string        `json:"schema"`
	Source         string        `json:"source"`
	Observed       time.Time     `json:"observed_at"`
	WarningSeconds int64         `json:"warn_seconds"`
	Entries        []observation `json:"entries"`
}
type signed struct {
	Report    report `json:"report"`
	Signature string `json:"signature"`
}

func (r report) payload() []byte {
	b, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	return append([]byte(schema+"\x00"), b...)
}

func verify(raw []byte, key ed25519.PublicKey, source string) (report, bool) {
	var s signed
	if gatewayrpc.Decode(bytes.NewReader(raw), &s) != nil {
		return report{}, false
	}
	r := s.Report
	sig, err := hex.DecodeString(s.Signature)
	payload := r.payload()
	if err != nil || len(key) != ed25519.PublicKeySize || len(payload) == 0 || !ed25519.Verify(key, payload, sig) || r.Schema != schema || r.Source != source || r.Observed.IsZero() || r.WarningSeconds <= 0 || r.WarningSeconds > 365*86400 {
		return report{}, false
	}
	p := Inventory{Source: source}
	for _, e := range r.Entries {
		p.Required = append(p.Required, e.Role)
		switch e.Reading {
		case "observed":
			if (e.Link != "verified" && e.Link != "invalid" && e.Link != "unavailable") || e.From.IsZero() || !e.Until.After(e.From) {
				return report{}, false
			}
		case "missing", "unreadable", "invalid":
			if e.Link != "" || !e.From.IsZero() || !e.Until.IsZero() {
				return report{}, false
			}
		default:
			return report{}, false
		}
	}
	return r, p.valid()
}

func (e observation) status(now time.Time, warning time.Duration) string {
	switch {
	case e.Reading != "observed":
		return e.Reading
	case now.Before(e.From):
		return "not_yet_valid"
	case !now.Before(e.Until):
		return "expired"
	case !now.Add(warning).Before(e.Until):
		return "renew_soon"
	default:
		return "current"
	}
}

// Reader is pinned independently from the report producer.
type Reader struct {
	Inventory     Inventory `json:"inventory"`
	PublicKey     string    `json:"public_key_hex"`
	Directory     string    `json:"directory"`
	MaxAgeSeconds int64     `json:"max_age_seconds"`
	WarnSeconds   int64     `json:"warn_seconds"`
}
type Entry struct {
	Link       string    `json:"issuer_status,omitempty"`
	Role       Role      `json:"role"`
	Status     string    `json:"status"`
	Until      time.Time `json:"expires_at,omitzero"`
	AffectedBy []string  `json:"affected_by,omitempty"`
}
type View struct {
	Deadline   time.Time `json:"refresh_by,omitzero"`
	Provenance string    `json:"provenance"`
	Freshness  string    `json:"freshness"`
	Observed   time.Time `json:"observed_at,omitzero"`
	Source     string    `json:"source"`
	Checked    time.Time `json:"checked_at"`
	Warning    int64     `json:"warn_seconds"`
	Entries    []Entry   `json:"entries"`
}

func (c Reader) Valid() bool {
	key, err := hex.DecodeString(c.PublicKey)
	return err == nil && len(key) == ed25519.PublicKeySize && !bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) && c.Inventory.valid() && filepath.IsAbs(c.Directory) && c.MaxAgeSeconds > 0 && c.MaxAgeSeconds <= 7*86400 && c.WarnSeconds > 0 && c.WarnSeconds <= 365*86400
}

func (c Reader) Read(now time.Time) View {
	v := View{Provenance: "unavailable", Freshness: "unknown", Source: c.Inventory.Source, Checked: now, Warning: c.WarnSeconds}
	readings := map[string]observation{}
	if !c.Valid() {
		return View{Provenance: "unavailable", Freshness: "unknown", Checked: now}
	}
	raw, err := securefiles.Read(filepath.Join(c.Directory, filename), 1<<20)
	key, _ := hex.DecodeString(c.PublicKey)
	switch {
	case err != nil:
	case bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")):
		v.Provenance = "unsigned"
	default:
		v.Provenance = "invalid"
		if r, ok := verify(raw, key, c.Inventory.Source); ok {
			v.Provenance, v.Observed = "verified", r.Observed
			switch {
			case r.Observed.After(now):
				v.Freshness = "future"
			case now.Sub(r.Observed) >= time.Duration(c.MaxAgeSeconds)*time.Second:
				v.Freshness = "stale"
			default:
				v.Freshness = "fresh"
				v.Deadline = r.Observed.Add(time.Duration(c.MaxAgeSeconds) * time.Second)
			}
			for _, e := range r.Entries {
				readings[e.Role.Name] = e
			}
		}
	}
	byName := map[string]Entry{}
	for _, role := range c.Inventory.Required {
		row := Entry{Role: role, Status: "unavailable"}
		if v.Provenance == "verified" {
			e, ok := readings[role.Name]
			switch {
			case !ok:
				row.Status = "missing"
			case e.Role != role:
				row.Status = "identity_mismatch"
			case v.Freshness != "fresh":
				row.Status = "unavailable"
			default:
				period := time.Duration(c.WarnSeconds) * time.Second
				row.Status, row.Until, row.Link = e.status(now, period), e.Until, e.Link
				for _, deadline := range []time.Time{e.From, e.Until.Add(-period), e.Until} {
					if deadline.After(now) && deadline.Before(v.Deadline) {
						v.Deadline = deadline
					}
				}
			}
		}
		byName[role.Name] = row
	}
	for _, row := range byName {
		for p := row.Role; p.Issuer != p.Name; {
			parent, ok := byName[p.Issuer]
			if !ok || len(row.AffectedBy) > 16 {
				break
			}
			if parent.Status != "current" || parent.Link != "verified" {
				row.AffectedBy = append(row.AffectedBy, p.Issuer)
			}
			p = parent.Role
		}
		v.Entries = append(v.Entries, row)
	}
	sort.Slice(v.Entries, func(i, j int) bool {
		a, b := v.Entries[i].Role, v.Entries[j].Role
		if a.Issuer != b.Issuer {
			return a.Issuer < b.Issuer
		}
		return a.Name < b.Name
	})
	return v
}
