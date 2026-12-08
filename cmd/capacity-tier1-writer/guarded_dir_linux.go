package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type writerGuardedDirConfig struct {
	Route         admission.GuardedDirRoute `json:"route"`
	Endpoint      string                    `json:"custodian_endpoint"`
	ServerSPKI    string                    `json:"custodian_spki_sha256"`
	LeaseTLS      securefiles.TLSFiles      `json:"lease_tls"`
	ReaderTLS     securefiles.TLSFiles      `json:"reader_tls"`
	OwnerEndpoint string                    `json:"owner_endpoint"`
	OwnerTLS      securefiles.TLSFiles      `json:"owner_tls"`
	CreateSeed    string                    `json:"create_seed_file,omitempty"`
}

func installGuardedDirWriter(ctx context.Context, server *tier1writer.Server, configs []writerGuardedDirConfig, garm writerGarmConfig, controller string) error {
	trust, err := securefiles.LoadTLS(garm.TLS)
	if err != nil {
		return err
	}
	entries := make([]tier1writer.GuardedDirWriterEnrollment, 0, len(configs))
	for _, config := range configs {
		leaseTrust, err := securefiles.LoadTLS(config.LeaseTLS)
		if err != nil {
			return err
		}
		readerTrust, err := securefiles.LoadTLS(config.ReaderTLS)
		if err != nil {
			return err
		}
		leaseKey := writeranchor.CheckpointKey(leaseTrust.Certificates[0].Leaf)
		readerKey := writeranchor.CheckpointKey(readerTrust.Certificates[0].Leaf)
		if leaseKey == "" || readerKey == "" || leaseKey == readerKey {
			return errConfig
		}
		ownerTrust, err := securefiles.LoadTLS(config.OwnerTLS)
		if err != nil {
			return err
		}
		lease, err := dircustody.NewClient(config.Endpoint, config.ServerSPKI, leaseTrust)
		if err != nil {
			return err
		}
		reader, err := dircustody.NewClient(config.Endpoint, config.ServerSPKI, readerTrust)
		if err != nil {
			return err
		}
		var signer ed25519.PrivateKey
		if config.CreateSeed != "" {
			raw, err := securefiles.Read(config.CreateSeed, 65)
			if err != nil {
				return err
			}
			seed, err := hex.DecodeString(string(bytes.TrimSuffix(raw, []byte("\n"))))
			clear(raw)
			if err != nil || len(seed) != ed25519.SeedSize {
				clear(seed)
				return errConfig
			}
			signer = ed25519.NewKeyFromSeed(seed)
			clear(seed)
		}
		entries = append(entries, tier1writer.GuardedDirWriterEnrollment{Route: config.Route, Lease: lease, Reader: reader,
			OwnerEndpoint: config.OwnerEndpoint, OwnerTLS: ownerTrust, CreateSigner: signer,
			ObservePool: func(ctx context.Context, scope admission.StockProviderAuthority) (stockidentity.Observation, error) {
				return stockidentity.Observe(ctx, stockidentity.Configuration{Endpoint: garm.Endpoint, TLS: trust,
					Provider: scope.ProviderName, Pool: scope.PoolID, ManagedServerKeyPin: garm.ProxyServerKeyPin, ManagedControllerID: controller})
			},
		})
	}
	return server.AttachGuardedDirWriter(ctx, entries)
}
