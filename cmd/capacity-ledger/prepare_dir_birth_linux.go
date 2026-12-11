//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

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

func prepareDirBirthScope(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	f := flag.NewFlagSet("prepare-dir-birth-scope", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("source", "", "existing private v32 runtime ledger")
	identity := f.String("identity-file", "", "independent runtime identity")
	config := f.String("config", "", "protected host commissioning and stock read configuration")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	} else if err != nil || f.NArg() != 0 || *source == "" || *identity == "" || *config == "" {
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
	if err != nil {
		return fail()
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
