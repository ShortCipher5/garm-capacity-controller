//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// The offline operator chooses two independent read-only endpoints and the
// frozen recipe. Only their opaque live observations enter the ledger operation.
type dirBirthRegistration struct {
	Host  dircommission.ReaderConfig `json:"host"`
	Stock struct {
		Endpoint   string               `json:"endpoint"`
		ServerSPKI string               `json:"server_spki_sha256"`
		TLS        securefiles.TLSFiles `json:"tls"`
	} `json:"stock"`
	Request admission.BrokerPoolProfileRequest `json:"request"`
	Policy  nativeapi.PolicySpec               `json:"policy"`
}

func (c dirBirthRegistration) validRecipe(p nativeapi.Policy) bool {
	s, r := c.Host.Scope, c.Request
	pool, ok := c.Policy.Pools[s.PoolID]
	if !ok || p.Host() != s.Host || p.Controller() != s.Controller || p.DomainID() != s.DomainID || p.Digest() != s.PolicyDigest || r.ExpectedProfileSequence != 0 || r.SizeProfile == "" || r.Authority.Controller != s.Controller || r.Authority.PoolID != s.PoolID || r.Authority.ProviderName == "" || r.Execution.Controller != s.Controller || r.Execution.Name != "" || r.Execution.Fingerprint != pool.Fingerprint || r.Execution.Image != pool.Image || r.Execution.Flavor != pool.Flavor || r.Execution.Arch != pool.Arch || r.Execution.Type != pool.Type || !slices.Equal(r.Execution.Profiles, pool.ExpectedProfiles) {
		return false
	}
	validPin := func(v string) bool {
		b, e := hex.DecodeString(v)
		return e == nil && len(b) == 32 && hex.EncodeToString(b) == v && v != strings.Repeat("0", 64)
	}
	checkReader := func(endpoint, pin string, files securefiles.TLSFiles) (*tls.Config, bool) {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !validPin(pin) {
			return nil, false
		}
		trust, e := securefiles.LoadTLS(files)
		return trust, e == nil
	}
	host, ok := checkReader(c.Host.Endpoint, c.Host.ServerSPKI, c.Host.TLS)
	if !ok {
		return false
	}
	stock, ok := checkReader(c.Stock.Endpoint, c.Stock.ServerSPKI, c.Stock.TLS)
	if !ok || c.Host.ServerSPKI == s.NativeServerKey || c.Host.Endpoint == c.Stock.Endpoint || !validPin(r.Authority.ClientFingerprint) {
		return false
	}
	leaf := func(t *tls.Config) string {
		h := sha256.Sum256(t.Certificates[0].Certificate[0])
		return hex.EncodeToString(h[:])
	}
	observer, stockReader := leaf(host), leaf(stock)
	for _, credential := range []string{observer, stockReader} {
		if credential == s.BirthClientLeaf || credential == s.OwnerClientLeaf || credential == s.OwnerServerLeaf || credential == r.Authority.ClientFingerprint {
			return false
		}
	}
	return observer != stockReader
}

func prepareDirBirthScope(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	f := flag.NewFlagSet("prepare-dir-birth-scope", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	check := f.Bool("check-config", false, "validate the private recipe without opening a ledger or calling a service")
	source := f.String("source", "", "existing private v32 runtime ledger")
	identity := f.String("identity-file", "", "independent runtime identity")
	config := f.String("config", "", "protected host commissioning and stock read configuration")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	} else if err != nil || f.NArg() != 0 || (!*check && (*source == "" || *identity == "")) || *config == "" {
		fmt.Fprintln(diagnostics, "prepare-dir-birth-scope requires a source, identity file, and private configuration")
		return 2
	}
	fail := func() int {
		fmt.Fprintln(diagnostics, "birth scope preparation refused. Verify the original runtime, signed host scope, pinned stock read and saved resource profile.")
		return 1
	}
	raw, err := securefiles.Read(*config, 1<<20)
	if err != nil {
		return fail()
	}
	var c dirBirthRegistration
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || !c.Host.Scope.Valid() || c.Stock.ServerSPKI == "" || c.Stock.ServerSPKI == c.Host.ServerSPKI {
		return fail()
	}
	policy, err := nativeapi.NewGuardedDirPolicy(c.Policy)
	if err != nil || !c.validRecipe(policy) {
		return fail()
	}
	if *check {
		fmt.Fprintln(out, "birth commissioning configuration valid")
		return 0
	}
	store, err := admission.OpenRuntimeSQLite(*source, *identity)
	if err != nil {
		return fail()
	}
	defer store.Close()
	witness, err := c.Host.Observe(ctx)
	if err != nil {
		return fail()
	}
	tlsConfig, err := securefiles.LoadTLS(c.Stock.TLS)
	if err != nil {
		return fail()
	}
	observed, err := stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: c.Stock.Endpoint, Provider: c.Request.Authority.ProviderName, Pool: c.Host.Scope.PoolID, ManagedServerKeyPin: c.Stock.ServerSPKI, ManagedControllerID: c.Host.Scope.Controller, TLS: tlsConfig})
	if err != nil {
		return fail()
	}
	if c.Request.SourceIdentity == "" {
		c.Request.SourceIdentity = observed.SourceIdentity()
	}
	receipt, err := store.PrepareDirBirthScope(ctx, witness, observed, c.Request, policy, c.Host.Scope.BirthClientLeaf)
	if err != nil {
		return fail()
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		fmt.Fprintln(diagnostics, "output failed. Repeat the original preparation to recover its receipt.")
		return 1
	}
	return 0
}
