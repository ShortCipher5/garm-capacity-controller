//go:build linux

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Stage-only packet: never opens a database, creates a key, signs, installs
// files, starts a service or reads a private key. Inputs are exact public
// copies and owner-controlled config snapshots. Redirect stdout to a new
// private file for independent physical review and signer verification.
func inspectPostTerminalPublicWebhook(args []string, out, diagnostics io.Writer) int {
	f := flag.NewFlagSet("inspect-post-terminal-public-webhook", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "private renewal config")
	if f.Parse(args) != nil || f.NArg() != 0 || *config == "" {
		return 2
	}
	var c renewalConfig
	if !privateJSONBound(*config, &c, admission.PostTerminalProofMaxBytes) || c.Reboot != nil {
		return 1
	}
	r, err := admission.ReadPublicWebhookSuccessorReview(admission.DIRRenewalRequest{
		PostTerminal: c.PostTerminal, PostTerminalValidThrough: c.PostTerminalValidThrough,
		PostTerminalTrustAnchors: c.PostTerminalTrustAnchors, PostTerminalPublicWebhook: c.PostTerminalPublicWebhook,
		Certificates: c.Certificates,
	}, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(diagnostics, "public webhook successor preflight refused: verify historical receipt/signature, exact same endpoint/SAN/key, approved root, staged chain and >24h horizon")
		return 1
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return 1
	}
	if n, err := out.Write(raw); err != nil || n != len(raw) {
		return 1
	}
	fmt.Fprintf(diagnostics, "public_webhook_successor_sha256=%s (stage-only; independent physical review still required)\n", r.SuccessorReviewDigest())
	return 0
}
