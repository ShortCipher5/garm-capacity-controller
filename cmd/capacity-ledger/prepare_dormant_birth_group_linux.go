//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

type dormantBirthGroupConfig struct {
	StockGarm022SHA256 string `json:"stock_garm_v0_2_2_sha256"`
	Controller         string `json:"controller"`
	Stock              struct {
		Endpoint   string               `json:"endpoint"`
		ServerSPKI string               `json:"server_spki_sha256"`
		TLS        securefiles.TLSFiles `json:"tls"`
	} `json:"stock"`
	Lanes []struct {
		Commission dircommission.ReaderConfig `json:"commission"`
		Inventory  dirinventory.ClientConfig  `json:"inventory"`
		Provider   string                     `json:"provider"`
	} `json:"lanes"`
}

func prepareDormantBirthGroup(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	f := flag.NewFlagSet("prepare-dir-dormant-group", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("source", "", "existing private v32 ledger")
	identity := f.String("identity-file", "", "independent ledger identity")
	config := f.String("config", "", "private two-lane commissioning recipe")
	allow := f.Bool("allow-prospective-dormant-group", false, "explicitly authorize first zero-cap prospective group only")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || !*allow || *source == "" || *identity == "" || *config == "" {
		fmt.Fprintln(diagnostics, "prepare-dir-dormant-group requires explicit prospective opt-in and private source, identity and config")
		return 2
	}
	fail := func(step string) int {
		fmt.Fprintf(diagnostics, "dormant group refused at %s; no readiness or grants authorized\n", step)
		return 1
	}
	b, err := securefiles.Read(*config, 1<<20)
	if err != nil {
		return fail("config")
	}
	var c dormantBirthGroupConfig
	if gatewayrpc.Decode(bytes.NewReader(b), &c) != nil || len(c.Lanes) != 2 || c.Controller == "" {
		return fail("config")
	}
	store, err := admission.OpenRuntimeSQLite(*source, *identity)
	if err != nil {
		return fail("private ledger")
	}
	defer store.Close()
	read, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ev, stock, step := observeDormantPair(read, c)
	if step != "" {
		return fail(step)
	}
	r, err := store.InitializeDormantBirthGroup(read, ev, stock)
	if err != nil {
		return fail("atomic new-ledger policy check")
	}
	if json.NewEncoder(out).Encode(r) != nil {
		fmt.Fprintln(diagnostics, "dormant group committed; output failed. Inspect existing policy/audit before any retry.")
		return 1
	}
	return 0
}

func observeDormantPair(read context.Context, c dormantBirthGroupConfig) ([]admission.DormantBirthLaneEvidence, stockidentity.EmptyManagedInventory, string) {
	return observeDormantPairRecovery(read, c, nil)
}

func observeDormantPairRecovery(read context.Context, c dormantBirthGroupConfig, recovery *dirroster.Graph) ([]admission.DormantBirthLaneEvidence, stockidentity.EmptyManagedInventory, string) {
	fail := func(step string) ([]admission.DormantBirthLaneEvidence, stockidentity.EmptyManagedInventory, string) {
		return nil, stockidentity.EmptyManagedInventory{}, step
	}
	if len(c.Lanes) != 2 || c.Controller == "" {
		return fail("config")
	}
	trust, err := securefiles.LoadTLS(c.Stock.TLS)
	if err != nil {
		return fail("managed stock TLS")
	}
	pins := map[string]bool{c.Stock.ServerSPKI: true}
	endpoints := map[string]bool{c.Stock.Endpoint: true}
	for _, lane := range c.Lanes {
		x, i := lane.Commission, lane.Inventory
		if !x.Scope.Valid() || x.Scope.Controller != c.Controller || i.Host != x.Scope.Host || i.HostIdentitySHA256 != x.Scope.HostIdentitySHA256 ||
			x.ServerSPKI == i.ServerSPKI || pins[x.ServerSPKI] || pins[i.ServerSPKI] || x.Endpoint == i.Endpoint || endpoints[x.Endpoint] || endpoints[i.Endpoint] || lane.Provider == "" {
			return fail("exact independent host roles")
		}
		pins[x.ServerSPKI], pins[i.ServerSPKI] = true, true
		endpoints[x.Endpoint], endpoints[i.Endpoint] = true, true
	}
	ev := make([]admission.DormantBirthLaneEvidence, 2)
	var last stockidentity.Configuration
	// Serial collection is bounded by a common deadline and every proof has
	// its own writer-time freshness check. Empty stock is checked last.
	for i, lane := range c.Lanes {
		last = stockidentity.Configuration{Endpoint: c.Stock.Endpoint, ManagedServerKeyPin: c.Stock.ServerSPKI,
			ManagedControllerID: c.Controller, Provider: lane.Provider, Pool: lane.Commission.Scope.PoolID, TLS: trust}
		seal, e := lane.Commission.Observe(read)
		if e != nil {
			return fail("verified host commission")
		}
		cl, e := lane.Inventory.Open()
		if e != nil {
			return fail("independent physical reader config")
		}
		var physical dirinventory.EmptyObservation
		if recovery != nil && lane.Inventory.Host == recovery.Host {
			physical, e = cl.ObserveEmptyRecovery(read, recovery.Digest())
		} else {
			physical, e = cl.ObserveEmpty(read)
		}
		cl.Close()
		if e != nil {
			return fail("complete physical inventory")
		}
		ev[i] = admission.DormantBirthLaneEvidence{Commission: seal, Physical: physical, PhysicalEndpoint: lane.Inventory.Endpoint, PhysicalServerSPKI: lane.Inventory.ServerSPKI}
	}
	var stock stockidentity.EmptyManagedInventory
	if recovery != nil {
		stock, err = stockidentity.ObserveEmptyManagedInventoryRecovery(read, last, recovery.StockGeneration)
	} else {
		stock, err = stockidentity.ObserveEmptyManagedInventory(read, last)
	}
	if err != nil || stock.ExecutableSHA256() != c.StockGarm022SHA256 {
		return fail("complete empty managed stock inventory and exact binary pin")
	}
	for i, lane := range c.Lanes {
		pool := stock.Pool(lane.Commission.Scope.PoolID)
		if !pool.Pool().Valid() || pool.Pool().Facts().Provider != lane.Provider {
			return fail("exact disabled stock pool readback")
		}
		ev[i].Pool = pool
	}
	return ev, stock, ""
}
