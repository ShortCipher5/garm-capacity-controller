//go:build linux

// capacity-dir-egress-authority is the independently installed, default-off
// launcher, fixed TCP relay and v2 issuer for one disposable capsule.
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
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"golang.org/x/sys/unix"
)

const configRoot = "/etc/garm-dir-egress-authority"
const stateRoot = "/var/lib/garm-dir-egress-authority"

var errDisabled = errors.New("dir egress authority disabled; use only the explicit disposable-capsule opt-in")
var errConfig = errors.New("dir egress authority config or credentials unavailable")

type ownerListenerConfig struct {
	Listen         string               `json:"listen"`
	TLS            securefiles.TLSFiles `json:"tls"`
	SettlementSPKI string               `json:"settlement_reader_spki_sha256"`
	OwnerSPKI      string               `json:"owner_spki_sha256"`
}

type config struct {
	GenerationSource *dircustody.GenerationSource `json:"generation_source,omitempty"`
	Enable           bool                         `json:"enable_disposable_authority"`
	Capsule          dircapsule.Config            `json:"enrollment"`
	SignerSeed       string                       `json:"signer_seed_file"`
	ProofTLS         securefiles.TLSFiles         `json:"proof_tls"`
	ProofListen      string                       `json:"proof_listen"`
	BrokerSPKI       string                       `json:"broker_reader_spki_sha256"`
	WriterSPKI       string                       `json:"writer_reader_spki_sha256"`
	RelayTLS         securefiles.TLSFiles         `json:"relay_client_tls"`
	FenceTLS         securefiles.TLSFiles         `json:"generation_fence_tls"`
	StockTLS         securefiles.TLSFiles         `json:"stock_tls"`
	StockEndpoint    string                       `json:"stock_endpoint"`
	StockSPKI        string                       `json:"stock_spki_sha256"`
	NativeOwner      *ownerListenerConfig         `json:"native_owner,omitempty"`
	StockProvider    string                       `json:"stock_provider"`
}

func privatePath(path string) bool {
	return strings.HasPrefix(path, configRoot+"/") && filepath.Clean(path) == path &&
		managedgarm.ValidateSupervisorFilePath(path) == nil
}

func loadConfig(path string) (config, error) {
	var cfg config
	if !privatePath(path) {
		return cfg, errConfig
	}
	raw, err := securefiles.Read(path, 32768)
	if err != nil {
		return cfg, errConfig
	}
	jsonIn := json.NewDecoder(bytes.NewReader(raw))
	jsonIn.DisallowUnknownFields()
	if jsonIn.Decode(&cfg) != nil || jsonIn.Decode(new(any)) != io.EOF {
		return config{}, errConfig
	}
	for _, files := range []securefiles.TLSFiles{cfg.ProofTLS, cfg.RelayTLS, cfg.StockTLS, cfg.FenceTLS} {
		if !privatePath(files.CA) || !privatePath(files.Certificate) || !privatePath(files.Key) {
			return config{}, errConfig
		}
	}
	if cfg.NativeOwner != nil {
		files := cfg.NativeOwner.TLS
		if !privatePath(files.CA) || !privatePath(files.Certificate) || !privatePath(files.Key) {
			return config{}, errConfig
		}
	}
	if !privatePath(cfg.SignerSeed) || !privatePath(cfg.Capsule.RuntimeManifest) {
		return config{}, errConfig
	}
	return cfg, nil
}

func key(path string) (ed25519.PrivateKey, error) {
	body, err := securefiles.Read(path, 65)
	if err != nil {
		return nil, errConfig
	}
	defer clear(body)
	trimmed := bytes.TrimSuffix(body, []byte("\n"))
	seed, err := hex.DecodeString(string(trimmed))
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize || hex.EncodeToString(seed) != string(trimmed) ||
		bytes.Equal(seed, make([]byte, ed25519.SeedSize)) {
		return nil, errConfig
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func parse(args []string) (mode, path string, err error) {
	if len(args) == 2 && args[0] == "pin" {
		return "pin", args[1], nil
	}
	if len(args) == 3 && args[0] == "serve" && args[1] == "--allow-disposable-dir-egress" {
		return "serve", args[2], nil
	}
	return "", "", errDisabled
}

func run(ctx context.Context, args []string, out io.Writer) error {
	mode, path, err := parse(args)
	if err != nil {
		return err
	}
	// The broker has no CAP_SYS_PTRACE or authority credential mount. Prevent
	// same-UID inspection by the broker before loading any authority material.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable authority process dumpability: %w", err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	if mode == "serve" && !cfg.Enable {
		return errDisabled
	}
	signer, err := key(cfg.SignerSeed)
	if err != nil {
		return err
	}
	defer clear(signer)
	if mode == "pin" {
		pin := cfg.Capsule.Pin(signer.Public().(ed25519.PublicKey))
		if !pin.Valid() {
			return errConfig
		}
		return json.NewEncoder(out).Encode(pin)
	}
	proof, err := securefiles.LoadTLS(cfg.ProofTLS)
	if err != nil {
		return errConfig
	}
	relay, err := securefiles.LoadTLS(cfg.RelayTLS)
	if err != nil {
		return errConfig
	}
	stock, err := securefiles.LoadTLS(cfg.StockTLS)
	if err != nil {
		return errConfig
	}
	fence, err := securefiles.LoadTLS(cfg.FenceTLS)
	if err != nil {
		return errConfig
	}
	var owner *dircapsule.OwnerListener
	if cfg.NativeOwner != nil {
		trust, err := securefiles.LoadTLS(cfg.NativeOwner.TLS)
		if err != nil {
			return errConfig
		}
		owner = &dircapsule.OwnerListener{Listen: cfg.NativeOwner.Listen, TLS: trust, OwnerSPKI: cfg.NativeOwner.OwnerSPKI, SettlementSPKI: cfg.NativeOwner.SettlementSPKI}
	}
	inputs := dircapsule.Inputs{
		Owner:     owner,
		StateRoot: stateRoot,
		IDs:       filepath.Join(stateRoot, "subordinate-ids"),
		Signer:    signer, ProofTLS: proof, ProofListen: cfg.ProofListen,
		BrokerSPKI: cfg.BrokerSPKI, WriterSPKI: cfg.WriterSPKI, RelayTLS: relay, FenceTLS: fence,
		Stock: stockidentity.Configuration{
			Endpoint: cfg.StockEndpoint, ManagedServerKeyPin: cfg.StockSPKI, TLS: stock,
			ManagedControllerID: cfg.Capsule.Allocation.Controller,
			Provider:            cfg.StockProvider, Pool: cfg.Capsule.Allocation.GARMPoolID,
		},
	}
	if cfg.GenerationSource != nil {
		if cfg.NativeOwner == nil {
			return errConfig
		}
		return cfg.GenerationSource.Run(ctx, func(ctx context.Context, e dircustody.HostGenerationEvidence) error {
			generation, err := cfg.Capsule.ForGeneration(e)
			if err != nil {
				return err
			}
			trusted := inputs
			trusted.Stock.ManagedControllerID = generation.Allocation.Controller
			trusted.Stock.Pool = generation.Allocation.GARMPoolID
			return dircapsule.Serve(ctx, generation, trusted)
		})
	}
	return dircapsule.Serve(ctx, cfg.Capsule, inputs)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
