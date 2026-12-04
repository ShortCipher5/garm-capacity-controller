package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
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
