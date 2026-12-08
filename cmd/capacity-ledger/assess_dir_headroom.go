package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type dirHeadroomConfiguration struct {
	Allocation      nativeidentity.DirAllocation `json:"allocation"`
	CustodianKeyHex string                       `json:"custodian_public_key_hex"`
	Challenge       string                       `json:"challenge"`
	FreeFloorBytes  uint64                       `json:"free_floor_bytes"`
}

func assessDirHeadroom(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("assess-dir-headroom", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	source := flags.String("source", "", "existing offline ledger")
	config := flags.String("config", "", "private reviewed allocation, custodian key, challenge and free-space floor")
	witness := flags.String("witness", "", "optional private signed headroom sample")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || *source == "" || *config == "" {
		fmt.Fprintln(stderr, "invalid assess-dir-headroom arguments; use capacity-ledger --help")
		return 2
	}
	var c dirHeadroomConfiguration
	raw, err := securefiles.Read(*config, 8192)
	if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &c) != nil || !c.Allocation.Valid() || c.FreeFloorBytes == 0 {
		fmt.Fprintln(stderr, "dir topology configuration unavailable or invalid")
		return 1
	}
	key, err := hex.DecodeString(c.CustodianKeyHex)
	challenge, decodeErr := hex.DecodeString(c.Challenge)
	if err != nil || len(key) != ed25519.PublicKeySize || c.CustodianKeyHex != hex.EncodeToString(key) || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) ||
		decodeErr != nil || len(challenge) != 32 || c.Challenge != hex.EncodeToString(challenge) || bytes.Equal(challenge, make([]byte, 32)) {
		fmt.Fprintln(stderr, "invalid dir custody key or challenge")
		return 1
	}
	var evidence nativeidentity.DirHeadroomEvidence
	if *witness != "" {
		payload, readErr := securefiles.Read(*witness, 4096)
		if readErr == nil {
			evidence, _ = nativeidentity.VerifyDirHeadroom(bytes.TrimSuffix(payload, []byte("\n")), ed25519.PublicKey(key), c.Challenge, time.Now())
		}
	}
	out, err := admission.AssessGuardedDirSQLiteFile(ctx, *source, c.Allocation, evidence, c.FreeFloorBytes)
	if err != nil {
		fmt.Fprintln(stderr, "dir assessment unavailable: requires an existing private current offline ledger")
		return 1
	}
	if json.NewEncoder(stdout).Encode(out) != nil {
		fmt.Fprintln(stderr, "dir assessment output failed")
		return 1
	}
	return 0
}
