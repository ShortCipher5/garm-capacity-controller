//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

var errRetirementEnrollment = errors.New("native retirement custody enrollment missing, invalid, or stale; verify the independently retained head for the enrolled owner")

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

func decodeRetirementOwnerFile(raw []byte) (retirementOwnerFile, error) {
	var in retirementOwnerFile
	if err := gatewayrpc.Decode(bytes.NewReader(raw), &in); err != nil ||
		!capsuleHash(in.Generation) || !capsuleHash(in.Scope) || in.Binding.Scope != in.Scope ||
		in.Head.Epoch == 0 || !capsuleHash(in.Head.CheckpointSHA256) || in.Head.CheckpointSHA256 == strings.Repeat("0", 64) {
		return retirementOwnerFile{}, errRetirementEnrollment
	}
	return in, nil
}

func loadRetirementOwnerFile(path string) (retirementOwnerFile, error) {
	raw, err := rootData(path, true, 16<<10)
	if err != nil {
		return retirementOwnerFile{}, errRetirementEnrollment
	}
	return decodeRetirementOwnerFile(raw)
}

// client validates the pinned roles and constructs the transport without
// dialing. The live owner verifies the independent head after matching epoch.
func (in retirementOwnerFile) client(ownerTLS, serverTLS *tls.Config) (*writeranchor.RetirementClient, error) {
	pair, err := rootPair(in.Certificate, in.Key)
	if err != nil {
		return nil, errRetirementEnrollment
	}
	ca, err := rootData(in.CA, false, 1<<20)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errRetirementEnrollment
	}
	ctrlOwner, err := retirementRoleLeaf(ownerTLS)
	if err != nil {
		return nil, errRetirementEnrollment
	}
	ctrlServer, err := retirementRoleLeaf(serverTLS)
	if err != nil {
		return nil, errRetirementEnrollment
	}
	tlsConfig := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}
	c, err := writeranchor.NewRetirementClient(writeranchor.ClientConfig{
		Endpoint: in.Endpoint, Binding: in.Binding, CustodianSPKISHA256: in.CustodianSPKI, ExpectedEpoch: in.Head.Epoch,
	}, tlsConfig, writeranchor.RetirementEnrollment{Binding: in.Binding, OwnerSPKISHA256: in.OwnerSPKI, OwnerGeneration: in.Generation})
	if err != nil || !c.SeparateRoleKeys(ctrlOwner, ctrlServer) {
		return nil, errRetirementEnrollment
	}
	return c, nil
}

func retirementOwnerEnrollment(path string, ownerTLS, serverTLS *tls.Config) nativecontrol.EnrolledRetirement {
	return func(ctx context.Context, generation, scope string) (*writeranchor.RetirementClient, writeranchor.Head, error) {
		if ctx == nil || ctx.Err() != nil || !capsuleHash(generation) || !capsuleHash(scope) {
			return nil, writeranchor.Head{}, errRetirementEnrollment
		}
		in, err := loadRetirementOwnerFile(path)
		if err != nil || in.Generation != generation || in.Scope != scope {
			return nil, writeranchor.Head{}, errRetirementEnrollment
		}
		c, err := in.client(ownerTLS, serverTLS)
		if err != nil {
			return nil, writeranchor.Head{}, err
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
		if enroll == nil {
			return nil, nil, errRetirementEnrollment
		}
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
