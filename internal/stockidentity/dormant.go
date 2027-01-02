package stockidentity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

// DormantObservation is a separate authenticated pool state read. Volatile
// state never changes the canonical pool ownership fingerprint.
type DormantObservation struct{ pool Observation }

func (o DormantObservation) Pool() Observation { return o.pool }

func disabledOneSlot(raw []byte) bool {
	m, err := parsePoolObject(raw, true)
	return err == nil && bytes.Equal(m["enabled"], []byte("false")) &&
		bytes.Equal(m["max_runners"], []byte("1")) &&
		bytes.Equal(m["min_idle_runners"], []byte("0"))
}

// NormalizeDormantStock022 is a wire-shape adapter, not evidence. Call it
// only after the private supervisor verifies the reviewed v0.2.2 executable.
// On that exact stock Pool response only, omitempty represents false/0.
func NormalizeDormantStock022(raw []byte) ([]byte, error) {
	m, err := parsePoolObject(raw, true)
	if err != nil {
		return nil, err
	}
	for k, zero := range map[string]string{"enabled": "false", "min_idle_runners": "0"} {
		if _, ok := m[k]; !ok {
			m[k] = json.RawMessage(zero)
		}
	}
	// Drop all non-public and nonessential fields before emitting the receipt.
	reduced := map[string]json.RawMessage{}
	for _, k := range []string{"enabled", "min_idle_runners", "max_runners", "id", "repo_id", "org_id", "enterprise_id", "provider_name", "flavor", "image", "os_type", "os_arch"} {
		if v, ok := m[k]; ok {
			reduced[k] = v
		}
	}
	out, err := json.Marshal(reduced)
	if err != nil || !disabledOneSlot(out) {
		return nil, ErrObservation
	}
	_, err = ParseFacts(out)
	return out, err
}

type EmptyManagedInventory struct {
	source, controller                string
	at                                time.Time
	scope                             managedsource.DormantScope
	pools                             [2]DormantObservation
	executable                        string
	evidenceSHA256                    string
	recoveryGeneration, recoveryNonce string
}

func (o EmptyManagedInventory) Pool(id string) DormantObservation {
	for _, pool := range o.pools {
		if pool.Pool().Facts().Pool == id {
			return pool
		}
	}
	return DormantObservation{}
}

func (o EmptyManagedInventory) Verified(source, controller string, want managedsource.DormantScope, now time.Time) bool {
	return o.source != "" && o.source == source && o.controller == controller &&
		!o.at.IsZero() && !o.at.After(now) && now.Sub(o.at) <= 30*time.Second && slices.Equal(o.scope.Pools, want.Pools) &&
		slices.Equal(o.scope.Providers, want.Providers) && slices.Equal(o.scope.Repositories, want.Repositories)
}
func (o EmptyManagedInventory) ExecutableSHA256() string   { return o.executable }
func (o EmptyManagedInventory) ObservedAt() time.Time      { return o.at }
func (o EmptyManagedInventory) EvidenceSHA256() string     { return o.evidenceSHA256 }
func (o EmptyManagedInventory) RecoveryGeneration() string { return o.recoveryGeneration }
func (o EmptyManagedInventory) RecoveryNonce() string      { return o.recoveryNonce }

// ObserveEmptyManagedInventory accepts only the paired dormant attestation
// from the pinned source after the server proves raw stock inventory empty.
// No local provider filtering participates in the proof.
func ObserveEmptyManagedInventory(ctx context.Context, c Configuration) (EmptyManagedInventory, error) {
	return observeEmptyManagedInventory(ctx, c, "")
}

// ObserveEmptyManagedInventoryRecovery requires the exact measured generation
// of the dedicated dormant reader, challenged over its existing pinned TLS.
func ObserveEmptyManagedInventoryRecovery(ctx context.Context, c Configuration, generation string) (EmptyManagedInventory, error) {
	if len(generation) != 64 || generation == strings.Repeat("0", 64) {
		return EmptyManagedInventory{}, ErrObservation
	}
	b, err := hex.DecodeString(generation)
	if err != nil || hex.EncodeToString(b) != generation {
		return EmptyManagedInventory{}, ErrObservation
	}
	return observeEmptyManagedInventory(ctx, c, generation)
}

func observeEmptyManagedInventory(ctx context.Context, c Configuration, generation string) (EmptyManagedInventory, error) {
	fail := func() (EmptyManagedInventory, error) { return EmptyManagedInventory{}, ErrObservation }
	if ctx == nil || ctx.Err() != nil || c.ManagedServerKeyPin == "" || ValidateConfiguration(c) != nil {
		return fail()
	}
	source, err := managedsource.New(c.Endpoint, c.ManagedServerKeyPin, c.ManagedControllerID, c.TLS)
	if err != nil {
		return fail()
	}
	defer source.CloseIdleConnections()
	u, err := url.Parse(c.Endpoint)
	if err != nil {
		return fail()
	}
	u.Path = managedsource.DormantInventoryPath
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fail()
	}
	req.Header.Set("Accept", "application/json")
	var nonce string
	if generation != "" {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return fail()
		}
		nonce = hex.EncodeToString(raw[:])
		req.Header.Set(managedsource.DormantRecoveryNonceHeader, nonce)
		req.Header.Set(managedsource.DormantGenerationHeader, generation)
	}
	at := time.Now().UTC()
	res, err := (&http.Client{Transport: source, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return fail()
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(b) > 4096 || res.StatusCode != http.StatusOK || res.Header.Get("Content-Range") != "" ||
		res.Header.Get("Link") != "" || ctx.Err() != nil || source.Identity() == "" {
		return fail()
	}
	if generation != "" && (len(res.Header.Values(managedsource.DormantRecoveryNonceHeader)) != 1 ||
		res.Header.Get(managedsource.DormantRecoveryNonceHeader) != nonce ||
		len(res.Header.Values(managedsource.DormantGenerationHeader)) != 1 ||
		res.Header.Get(managedsource.DormantGenerationHeader) != generation) {
		return fail()
	}
	wire, ok := parseDormantScope(b)
	if !ok {
		return fail()
	}
	o := EmptyManagedInventory{source: source.Identity(), controller: source.ControllerID(), at: at, scope: wire.Scope, executable: wire.ExecutableSHA256, evidenceSHA256: hex.EncodeToString(dormantEvidenceSHA(b)), recoveryGeneration: generation, recoveryNonce: nonce}
	for i, raw := range wire.Pools {
		f, err := ParseFacts(raw)
		if err != nil || !disabledOneSlot(raw) || f.Pool != wire.Scope.Pools[i] ||
			!slices.Contains(wire.Scope.Repositories, f.Repository) || !slices.Contains(wire.Scope.Providers, f.Provider) {
			return fail()
		}
		o.pools[i] = DormantObservation{pool: Observation{controller: o.controller, facts: f, source: o.source, at: o.at, valid: true}}
	}
	return o, nil
}

func parseDormantScope(raw []byte) (managedsource.DormantStock022, bool) {
	var full managedsource.DormantStock022
	if json.Unmarshal(raw, &full) != nil {
		return full, false
	}
	v, err := hex.DecodeString(full.ExecutableSHA256)
	if err != nil || len(v) != 32 || hex.EncodeToString(v) != full.ExecutableSHA256 || full.ExecutableSHA256 == strings.Repeat("0", 64) {
		return full, false
	}
	s := full.Scope
	canonical, err := json.Marshal(full)
	if err != nil || !bytes.Equal(canonical, bytes.Trim(raw, " \t\r\n")) || len(full.Pools) != 2 ||
		len(s.Pools) != 2 || len(s.Repositories) != 2 || len(s.Providers) < 1 || len(s.Providers) > 2 ||
		s.Pools[0] >= s.Pools[1] || s.Repositories[0] >= s.Repositories[1] ||
		len(s.Providers) == 2 && s.Providers[0] >= s.Providers[1] {
		return full, false
	}
	for _, id := range append(append([]string{}, s.Pools...), s.Repositories...) {
		if !uuid(id) {
			return full, false
		}
	}
	for _, name := range s.Providers {
		if name == "" || len(name) > 512 {
			return full, false
		}
	}
	return full, true
}

func dormantEvidenceSHA(b []byte) []byte { d := sha256.Sum256(b); return d[:] }
