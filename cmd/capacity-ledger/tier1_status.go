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
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func tier1Status(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tier1-status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "existing private qualification ledger")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *source == "" {
		fmt.Fprintln(stderr, "invalid tier1-status arguments; use capacity-ledger --help")
		return 2
	}
	report, err := admission.InspectGuardedTier1SQLiteFile(ctx, *source)
	if err != nil {
		fmt.Fprintln(stderr, "tier1 status unavailable: requires an existing private offline Tier 1 prepared ledger; nothing migrated or resumed")
		return 1
	}
	if json.NewEncoder(stdout).Encode(report) != nil {
		fmt.Fprintln(stderr, "tier1 status output failed")
		return 1
	}
	return 0
}

func prepareTier1Journal(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("prepare-tier1-journal", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "existing private offline qualification ledger")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *source == "" {
		fmt.Fprintln(stderr, "invalid prepare-tier1-journal arguments; use capacity-ledger --help")
		return 2
	}
	if err := admission.PrepareGuardedTier1SQLiteFile(ctx, *source); err != nil {
		fmt.Fprintln(stderr, "prepare-tier1-journal refused: requires an existing private offline ledger without runtime lineage; nothing overwritten or activated")
		return 1
	}
	fmt.Fprintln(stdout, "guarded Tier 1 journal prepared on offline ledger; runtime writes remain disabled")
	return 0
}

func migrateTier1Active(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("migrate-tier1-active", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "existing private active runtime ledger")
	identity := flags.String("identity-file", "", "independent private runtime identity file")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *source == "" || *identity == "" {
		fmt.Fprintln(stderr, "invalid migrate-tier1-active arguments; use capacity-ledger --help")
		return 2
	}
	if err := admission.MigrateActiveTier1SQLite(ctx, *source, *identity); err != nil {
		fmt.Fprintln(stderr, "migrate-tier1-active refused: requires an owned v32 active runtime ledger and matching identity; ledger unchanged")
		return 1
	}
	fmt.Fprintln(stdout, "active runtime ledger migrated to Tier 1 v33; remains blocked until explicit activation record is committed")
	return 0
}

func activateTier1Active(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("activate-tier1-active", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "existing migrated v33 active runtime ledger")
	identity := flags.String("identity-file", "", "independent private runtime identity file")
	activationPath := flags.String("activation", "", "private Tier 1 activation JSON document")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *source == "" || *identity == "" || *activationPath == "" {
		fmt.Fprintln(stderr, "invalid activate-tier1-active arguments; use capacity-ledger --help")
		return 2
	}
	raw, err := securefiles.Read(*activationPath, 32<<10)
	if err != nil {
		fmt.Fprintln(stderr, "activate-tier1-active refused: private activation document unavailable")
		return 1
	}
	var spec admission.Tier1ActivationSpec
	if gatewayrpc.Decode(bytes.NewReader(raw), &spec) != nil {
		fmt.Fprintln(stderr, "activate-tier1-active refused: invalid activation JSON")
		return 1
	}
	rec, err := admission.ActivateTier1ActiveLedger(ctx, *source, *identity, spec)
	if err != nil {
		fmt.Fprintln(stderr, "activate-tier1-active refused: activation inputs missing, mismatched, or ledger unmigrated; ledger remains blocked")
		return 1
	}
	if json.NewEncoder(stdout).Encode(rec) != nil {
		fmt.Fprintln(stderr, "activate-tier1-active output failed")
		return 1
	}
	return 0
}
