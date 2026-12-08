//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const usage = "capacity-dir-custodian provision|serve PRIVATE_CONFIG"

type configuration struct {
	EnableCustody bool                      `json:"enable_custody"`
	Enrollment    dircustody.Enrollment     `json:"enrollment"`
	Journal       string                    `json:"journal_directory"`
	Listen        string                    `json:"listen"`
	TLS           securefiles.TLSFiles      `json:"server_tls"`
	AnchorTLS     securefiles.TLSFiles      `json:"anchor_tls"`
	Anchor        writeranchor.ClientConfig `json:"anchor"`
	AnchorOwner   string                    `json:"anchor_client_spki_sha256"`
	OwnerClient   string                    `json:"owner_client_spki_sha256"`
	ReaderClient  string                    `json:"reader_client_spki_sha256"`
	OwnerPublic   string                    `json:"owner_receipt_public_key_hex"`
	Enforcer      string                    `json:"enforcer_public_key_hex"`
	SigningSeed   string                    `json:"storage_receipt_seed_file"`
}

func decodeKey(raw []byte) ([]byte, error) {
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	key, err := hex.DecodeString(string(raw))
	if err != nil || len(key) != ed25519.SeedSize || hex.EncodeToString(key) != string(raw) || bytes.Equal(key, make([]byte, ed25519.SeedSize)) {
		return nil, dircustody.ErrHeld
	}
	return key, nil
}

func load(path string, dst *configuration) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dircustody.ErrHeld
	}
	raw, err := securefiles.Read(path, 32768)
	if err != nil {
		return dircustody.ErrHeld
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(dst) != nil || dec.Decode(&extra) != io.EOF {
		return dircustody.ErrHeld
	}
	return nil
}

func serve(ctx context.Context, c configuration) error {
	if !c.EnableCustody || c.Anchor.ExpectedEpoch != c.Enrollment.InitialHead.Epoch ||
		c.AnchorOwner == c.OwnerClient || c.AnchorOwner == c.ReaderClient {
		return dircustody.ErrHeld
	}
	for _, p := range []string{c.TLS.CA, c.TLS.Certificate, c.TLS.Key, c.AnchorTLS.CA, c.AnchorTLS.Certificate, c.AnchorTLS.Key, c.SigningSeed} {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dircustody.ErrHeld
		}
	}
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	anchorTrust, err := securefiles.LoadTLS(c.AnchorTLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	anchor, err := writeranchor.NewRetirementClient(c.Anchor, anchorTrust, writeranchor.RetirementEnrollment{
		Binding: c.Anchor.Binding, OwnerSPKISHA256: c.AnchorOwner, OwnerGeneration: c.Enrollment.Allocation.OwnerIncarnation,
	})
	if err != nil || !anchor.SeparateRoleKeys(trust.Certificates[0].Leaf) {
		return dircustody.ErrHeld
	}
	owner, ownerErr := decodeKey([]byte(c.OwnerPublic))
	enforcer, enforcerErr := decodeKey([]byte(c.Enforcer))
	raw, readErr := securefiles.Read(c.SigningSeed, 65)
	if ownerErr != nil || enforcerErr != nil || readErr != nil {
		return dircustody.ErrHeld
	}
	defer clear(raw)
	seed, err := decodeKey(raw)
	if err != nil {
		return dircustody.ErrHeld
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	custodian, err := dircustody.Open(c.Enrollment, c.Journal, anchor, owner, enforcer, key)
	if err != nil {
		return err
	}
	server, err := dircustody.NewServer(c.Listen, trust, custodian, c.OwnerClient, c.ReaderClient)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS("", "") }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return dircustody.ErrHeld
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(cut); err != nil {
			_ = server.Close()
			return dircustody.ErrHeld
		}
		<-done
		return nil
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 2 || (args[0] != "provision" && args[0] != "serve") || os.Geteuid() != 0 || ctx.Err() != nil {
		return dircustody.ErrHeld
	}
	var cfg configuration
	if err := load(args[1], &cfg); err != nil {
		return err
	}
	if args[0] == "provision" {
		return dircustody.Provision(cfg.Journal, cfg.Enrollment)
	}
	return serve(ctx, cfg)
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Println(usage)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
