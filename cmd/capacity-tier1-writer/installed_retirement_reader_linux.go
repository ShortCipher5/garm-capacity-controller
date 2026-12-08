//go:build linux

package main

import (
	"crypto/tls"
	"crypto/x509"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// The installed writer receives only a separately enrolled read-only certificate.
type installedRetirementReaderConfig struct {
	Endpoint      string               `json:"endpoint"`
	Binding       writeranchor.Binding `json:"binding"`
	CustodianSPKI string               `json:"custodian_spki_sha256"`
	OwnerSPKI     string               `json:"owner_spki_sha256"`
	ReaderSPKI    string               `json:"reader_spki_sha256"`
	TLS           securefiles.TLSFiles `json:"tls"`
}

func validInstalledRetirementPin(s string) bool {
	return isHex32(s) && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
}

func validateInstalledRetirementReaderConfig(cfg writerServeConfig) error {
	hosts := make(map[string]struct{})
	for _, pool := range cfg.Pools {
		for host, owner := range pool.Hosts {
			hosts[host] = struct{}{}
			in, ok := cfg.RetirementReaders[host]
			if !ok || in.Endpoint == "" || in.Binding.Scope != owner.ExpectedOwnerScope ||
				!validInstalledRetirementPin(owner.ExpectedOwnerEpoch) ||
				!validInstalledRetirementPin(in.Binding.Scope) || !validInstalledRetirementPin(in.Binding.Authority) ||
				!validInstalledRetirementPin(in.Binding.Lineage) || in.Binding.Authority == in.Binding.Scope ||
				in.Binding.Lineage == in.Binding.Scope || in.Binding.Lineage == in.Binding.Authority ||
				!validInstalledRetirementPin(in.CustodianSPKI) || !validInstalledRetirementPin(in.OwnerSPKI) ||
				!validInstalledRetirementPin(in.ReaderSPKI) || in.OwnerSPKI == in.ReaderSPKI ||
				in.CustodianSPKI == in.OwnerSPKI || in.CustodianSPKI == in.ReaderSPKI {
				return errGuardedOwnerCustody
			}
		}
	}
	if (!cfg.guardedDirEnabled && len(hosts) == 0) || len(hosts) != len(cfg.RetirementReaders) {
		return errGuardedOwnerCustody
	}
	return nil
}

func installedRetirementReader(in installedRetirementReaderConfig, owner writerHostConfig, roles ...*tls.Config) (*writeranchor.RetirementReceiptReader, error) {
	creds, err := securefiles.LoadTLS(in.TLS)
	if err != nil {
		return nil, errGuardedOwnerCustody
	}
	client, err := writeranchor.NewRetirementReceiptReader(writeranchor.ClientConfig{
		Endpoint: in.Endpoint, Binding: in.Binding, CustodianSPKISHA256: in.CustodianSPKI,
	}, creds, writeranchor.RetirementEnrollment{
		Binding: in.Binding, OwnerSPKISHA256: in.OwnerSPKI, OwnerGeneration: owner.ExpectedOwnerEpoch,
	}, in.ReaderSPKI)
	if err != nil {
		return nil, errGuardedOwnerCustody
	}
	for _, role := range roles {
		if role == nil || len(role.Certificates) != 1 || len(role.Certificates[0].Certificate) == 0 {
			return nil, errGuardedOwnerCustody
		}
		leaf, err := x509.ParseCertificate(role.Certificates[0].Certificate[0])
		if err != nil || !client.SeparateRoleKeys(leaf) {
			return nil, errGuardedOwnerCustody
		}
	}
	return client, nil
}
