//go:build linux

package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type capDenialAllocatorConfig struct {
	Endpoint              string               `json:"endpoint"`
	ServerLeafFingerprint string               `json:"server_leaf_fingerprint"`
	ExpectedLineageID     string               `json:"expected_lineage_id"`
	TLS                   securefiles.TLSFiles `json:"tls"`
}

// observe-cap-denial has no ledger opener or operator methods. The private
// request file uses the existing ObserveCapDenialRequest JSON schema:
// candidate_spec, decision_audit_sequence, expected_policy_revision and
// expected_charged_runner (A's original ledger request key, not its name).
func runObserveCapDenial(ctx context.Context, fs *flag.FlagSet, args []string, stdout io.Writer) error {
	cfgPath := fs.String("config", "", "private allocator client config (endpoint, server_leaf_fingerprint, expected_lineage_id, tls)")
	reqPath := fs.String("request", "", "private ObserveCapDenialRequest JSON (candidate and original A charge key)")
	group := fs.String("expected-group", "", "exact independently reviewed shared group ID (cap one trial)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *cfgPath == "" || *reqPath == "" || *group == "" || ctx == nil || ctx.Err() != nil {
		return errConfig
	}
	raw, err := securefiles.Read(*reqPath, 16<<10)
	if err != nil {
		return err
	}
	var req tier1writer.ObserveCapDenialRequest
	if gatewayrpc.Decode(bytes.NewReader(raw), &req) != nil || tier1writer.ValidateCapDenialCaptureInput(req, *group) != nil {
		return tier1writer.ErrCapDenialCaptureInput
	}
	raw, err = securefiles.Read(*cfgPath, 16<<10)
	if err != nil {
		return err
	}
	var cfg capDenialAllocatorConfig
	if gatewayrpc.Decode(bytes.NewReader(raw), &cfg) != nil ||
		!isHex32(cfg.ServerLeafFingerprint) || strings.Trim(cfg.ServerLeafFingerprint, "0") == "" || !isHex32(cfg.ExpectedLineageID) || strings.Trim(cfg.ExpectedLineageID, "0") == "" {
		return errConfig
	}
	tlsConfig, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return err
	}
	client, err := tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint: cfg.Endpoint, ServerLeafFingerprint: cfg.ServerLeafFingerprint, ExpectedLineageID: cfg.ExpectedLineageID,
	}, tlsConfig)
	if err != nil {
		return err
	}
	defer client.Close()
	out, err := client.CaptureSharedCapDenial(ctx, req, *group)
	if err != nil {
		return err
	}
	return printJSON(stdout, out)
}
