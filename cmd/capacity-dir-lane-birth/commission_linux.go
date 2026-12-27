//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/lanebirth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// The commissioning listener is a separate read-only role. It cannot accept
// allocation, dispatch or promotion requests or report a live Incus identity.
type commissioningConfig struct {
	BirthClientLeaf string               `json:"birth_client_leaf"`
	Listen          string               `json:"listen"`
	TLS             securefiles.TLSFiles `json:"server_tls"`
	ObserverLeaf    string               `json:"observer_leaf"`
	HostIdentity    string               `json:"host_identity_sha256"`
	OwnerClientLeaf string               `json:"future_owner_client_leaf"`
	OwnerServerLeaf string               `json:"future_owner_server_leaf"`
}

type commissioner struct {
	serverSPKI      string
	server          *http.Server
	withdrawalReady func(context.Context) error
	inspect         func(context.Context) (string, error)
}

func makeCommissioner(c config, onboard dircustody.OnboardingConfig, native tls.Certificate, live bool) (*commissioner, error) {
	k := c.Commissioning
	if k == nil {
		return nil, lanebirth.ErrHeld
	}
	host, port, err := net.SplitHostPort(k.Listen)
	if err != nil || net.ParseIP(host) == nil || net.ParseIP(host).IsUnspecified() || port == "" {
		return nil, lanebirth.ErrHeld
	}
	for _, file := range []string{k.TLS.CA, k.TLS.Certificate, k.TLS.Key} {
		if live && managedgarm.ValidateSupervisorFilePath(file) != nil {
			return nil, lanebirth.ErrHeld
		}
	}
	trust, err := securefiles.LoadTLS(k.TLS)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	srvLeaf := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(srvLeaf[:]) == k.ObserverLeaf || hex.EncodeToString(srvLeaf[:]) == k.OwnerClientLeaf || hex.EncodeToString(srvLeaf[:]) == k.OwnerServerLeaf {
		return nil, lanebirth.ErrHeld
	}
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	serverPin := hex.EncodeToString(key[:])
	scope := firstScope(c)
	verify := func(ctx context.Context, check func(context.Context, string, dircustody.OnboardingConfig, dircustody.InitialHostCommission) error) (string, error) {
		boot, err := nativecapsule.CommissioningBootID(scope.HostIdentitySHA256)
		if err != nil {
			return "", err
		}
		if err := check(ctx, c.StateDirectory, onboard, dircustody.InitialHostCommission{Scope: scope, BootID: boot, ServerSPKI: serverPin, ObserverLeaf: k.ObserverLeaf}); err != nil {
			return "", err
		}
		return boot, nil
	}
	inspect := func(ctx context.Context) (string, error) { return verify(ctx, dircustody.VerifyHostCommission) }
	withdrawalReady := func(ctx context.Context) error {
		_, err := verify(ctx, dircustody.VerifyWithdrawalCommission)
		return err
	}
	handler, err := dircommission.Handler(scope, k.ObserverLeaf, serverPin, native, inspect)
	if err != nil {
		return nil, err
	}
	trust.ClientCAs = trust.RootCAs
	trust.ClientAuth = tls.RequireAndVerifyClientCert
	trust.MinVersion = tls.VersionTLS13
	trust.MaxVersion = tls.VersionTLS13
	trust.SessionTicketsDisabled = true
	return &commissioner{serverSPKI: serverPin, server: &http.Server{Addr: k.Listen, Handler: handler, TLSConfig: trust, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8192}, inspect: inspect, withdrawalReady: withdrawalReady}, nil
}

func (c *commissioner) serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { c.server.Close() })
	defer stop()
	err := c.server.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func firstScope(c config) dircommission.Scope {
	k := c.Commissioning
	a := c.Storage
	id := laneprovision.LaneKey{Controller: a.Controller, Host: a.Host, GroupID: a.GroupID, Epoch: 1}
	if c.PoolScoped {
		id.Pool = a.GARMPoolID
	}
	return dircommission.Scope{BirthClientLeaf: k.BirthClientLeaf, Controller: a.Controller, Host: a.Host, GroupID: a.GroupID, RepositoryID: a.RepositoryID, RepositoryNumericID: c.RepositoryNumericID, PoolID: a.GARMPoolID, DomainID: a.DomainID, PolicyDigest: a.PolicyDigest, OwnerIncarnation: a.OwnerIncarnation, OwnerScopeSHA256: a.OwnerScopeSHA256, NativeServerKey: a.NativeServerKey, OwnerClientLeaf: k.OwnerClientLeaf, OwnerServerLeaf: k.OwnerServerLeaf, RequestKey: id.AllocationID(), HostIdentitySHA256: k.HostIdentity, OnboardingSHA256: c.OnboardingDigest}
}
