//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type retirementOwnerFile struct {
	Scope         string               `json:"owner_scope_sha256"`
	Generation    string               `json:"owner_generation"`
	Binding       writeranchor.Binding `json:"binding"`
	Head          writeranchor.Head    `json:"head"`
	Endpoint      string               `json:"endpoint"`
	CustodianSPKI string               `json:"custodian_spki_sha256"`
	OwnerSPKI     string               `json:"owner_spki_sha256"`
	Certificate   string               `json:"certificate"`
	Key           string               `json:"key"`
	CA            string               `json:"ca"`
}

func retirementRoleLeaf(conf *tls.Config) (*x509.Certificate, error) {
	if conf == nil || len(conf.Certificates) != 1 || len(conf.Certificates[0].Certificate) == 0 {
		return nil, errOwner
	}
	return x509.ParseCertificate(conf.Certificates[0].Certificate[0])
}

func retirementOwnerEnrollment(path string, ownerTLS, serverTLS *tls.Config) nativecontrol.EnrolledRetirement {
	return func(ctx context.Context, generation, scope string) (*writeranchor.RetirementClient, writeranchor.Head, error) {
		if ctx == nil || ctx.Err() != nil || !capsuleHash(generation) || !capsuleHash(scope) {
			return nil, writeranchor.Head{}, errOwner
		}
		raw, err := rootData(path, true, 16<<10)
		if err != nil {
			return nil, writeranchor.Head{}, errOwner
		}
		var in retirementOwnerFile
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || in.Generation != generation || in.Scope != scope || in.Binding.Scope != scope {
			return nil, writeranchor.Head{}, errOwner
		}
		pair, err := rootPair(in.Certificate, in.Key)
		if err != nil {
			return nil, writeranchor.Head{}, errOwner
		}
		ca, err := rootData(in.CA, false, 1<<20)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(ca) {
			return nil, writeranchor.Head{}, errOwner
		}
		ctrlOwner, err := retirementRoleLeaf(ownerTLS)
		if err != nil {
			return nil, writeranchor.Head{}, errOwner
		}
		ctrlServer, err := retirementRoleLeaf(serverTLS)
		if err != nil {
			return nil, writeranchor.Head{}, errOwner
		}
		tlsConfig := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}
		c, err := writeranchor.NewRetirementClient(writeranchor.ClientConfig{
			Endpoint: in.Endpoint, Binding: in.Binding, CustodianSPKISHA256: in.CustodianSPKI, ExpectedEpoch: in.Head.Epoch,
		}, tlsConfig, writeranchor.RetirementEnrollment{Binding: in.Binding, OwnerSPKISHA256: in.OwnerSPKI, OwnerGeneration: in.Generation})
		if err != nil || !c.SeparateRoleKeys(ctrlOwner, ctrlServer) {
			return nil, writeranchor.Head{}, errOwner
		}
		return c, in.Head, nil
	}
}

func newConfiguredGuardedOwner(ctx context.Context, api *nativeapi.Client, policy nativeapi.Policy, claims *nativecontrol.ClaimClient, quota *nativequota.Reader, pools *nativequota.PoolReader, serverTLS, ownerTLS *tls.Config, cfg controlConfig) (*http.Server, func(), error) {
	var enroll nativecontrol.EnrolledRetirement
	if cfg.RetirementEnrollment != "" {
		enroll = retirementOwnerEnrollment(cfg.RetirementEnrollment, ownerTLS, serverTLS)
	}
	if cfg.EnableCounterCustody {
		procRoot, err := nativecapsule.OpenQualifiedOwnerProcRoot(ctx)
		if err != nil {
			return nil, nil, errOwner
		}
		server, closeCounters, err := nativecontrol.NewGuardedExecutionServerWithCounters(ctx, api, policy, claims, quota, pools, serverTLS, ownerTLS, cfg.ControllerClientLeaf, procRoot, enroll)
		if err != nil {
			_ = procRoot.Close()
			return nil, nil, err
		}
		return server, func() {
			closeCounters()
			_ = procRoot.Close()
		}, nil
	}
	if enroll == nil {
		server, err := nativecontrol.NewGuardedExecutionServer(api, policy, claims, quota, pools, serverTLS, ownerTLS, cfg.ControllerClientLeaf)
		return server, func() {}, err
	}
	server, err := nativecontrol.NewCustodyGuardedExecutionServer(api, policy, claims, quota, pools, serverTLS, ownerTLS, cfg.ControllerClientLeaf, enroll)
	return server, func() {}, err
}
