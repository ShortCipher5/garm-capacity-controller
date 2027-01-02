//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirphysicalinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type inventoryRoute struct {
	OwnerJournal string `json:"owner_journal"`
	OwnerPublic  string `json:"owner_public_key"`

	CustodyPrivateAddress string `json:"custody_private_address,omitempty"`

	Custody     fenceConfig                 `json:"custody_status"`
	BirthConfig string                      `json:"birth_config"`
	Source      dircustody.GenerationSource `json:"generation_source"`
	LXCVersion  string                      `json:"lxc_version"`
}
type inventoryConfig struct {
	Enabled    bool                                 `json:"enable_inventory"`
	Listen     string                               `json:"listen"`
	Host       string                               `json:"host"`
	Machine    string                               `json:"host_identity_sha256"`
	TLS        securefiles.TLSFiles                 `json:"server_tls"`
	ReaderLeaf string                               `json:"reader_leaf"`
	Services   []dirphysicalinventory.ProcessPolicy `json:"system_services"`
	Routes     []inventoryRoute                     `json:"routes"`
}

func runInventory(ctx context.Context, mode, path string, recoveryPath ...string) error {
	live := mode == "inventory" || mode == "inventory-recovery"
	var cfg inventoryConfig
	if err := load(path, &cfg); err != nil {
		return err
	}
	if live && (os.Geteuid() != 0 || !cfg.Enabled || managedgarm.ValidateSupervisorFilePath(path) != nil) {
		return dirinventory.ErrIncomplete
	}
	ip, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || net.ParseIP(ip) == nil || net.ParseIP(ip).IsUnspecified() || port == "" || len(cfg.Routes) == 0 || len(cfg.Routes) > 128 {
		return dirinventory.ErrIncomplete
	}
	host := dirphysicalinventory.Host{Name: cfg.Host, Machine: cfg.Machine, Services: cfg.Services}
	if err := dirphysicalinventory.CheckServices(cfg.Services); err != nil {
		return err
	}
	trust, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return err
	}
	for _, p := range []string{cfg.TLS.Certificate, cfg.TLS.CA, cfg.TLS.Key} {
		if live && managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dirinventory.ErrIncomplete
		}
	}
	for _, route := range cfg.Routes {
		var c config
		if live && managedgarm.ValidateSupervisorFilePath(route.BirthConfig) != nil {
			return dirinventory.ErrIncomplete
		}
		if err := load(route.BirthConfig, &c); err != nil {
			return err
		}
		s := route.Source
		if c.Commissioning == nil || c.Storage.Host != cfg.Host || c.Commissioning.HostIdentity != cfg.Machine || route.LXCVersion == "" || s.HandoffDirectory != c.HandoffDirectory || s.Controller != c.Storage.Controller || s.Host != cfg.Host || s.GroupID != c.Storage.GroupID || s.RepositoryID != c.Storage.RepositoryID || s.Pool != c.Storage.GARMPoolID || s.FenceEndpoint != c.Fence.Endpoint || s.FenceServerSPKI != c.Fence.Pin || s.WriterPublicKey != c.Writer.PublicKey || s.FenceTLS.Key == c.Fence.TLS.Key || s.FenceTLS.Key == cfg.TLS.Key {
			return dirinventory.ErrIncomplete
		}
		for _, p := range []string{c.OnboardingFile, c.Commissioning.TLS.Certificate, s.FenceTLS.Key, s.FenceTLS.Certificate, s.FenceTLS.CA} {
			if live && managedgarm.ValidateSupervisorFilePath(p) != nil {
				return dirinventory.ErrIncomplete
			}
		}
		var onboard dircustody.OnboardingConfig
		if err := load(c.OnboardingFile, &onboard); err != nil {
			return err
		}
		pol, err := nativeapi.NewGuardedDirPolicy(c.Policy)
		if err != nil || pol.Digest() != c.Storage.PolicyDigest || pol.Host() != c.Storage.Host || pol.Controller() != c.Storage.Controller {
			return dirinventory.ErrIncomplete
		}
		scope := firstScope(c)
		if onboard.CheckFixedMedia() != nil || onboard.HostMode != dircustody.HostModeDedicated || !scope.Valid() || !onboard.CoversBacking(c.Storage) || scope.OnboardingSHA256 != onboard.Digest() {
			return dirinventory.ErrIncomplete
		}
		public, err := securefiles.Read(c.Commissioning.TLS.Certificate, 1<<18)
		if err != nil {
			return err
		}
		b, extra := pem.Decode(public)
		if b == nil || b.Type != "CERTIFICATE" || len(strings.TrimSpace(string(extra))) != 0 {
			return dirinventory.ErrIncomplete
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return err
		}
		pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		key, err := hex.DecodeString(s.WriterPublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return dirinventory.ErrIncomplete
		}
		f, err := securefiles.LoadTLS(s.FenceTLS)
		if err != nil {
			return err
		}
		if string(f.Certificates[0].Certificate[0]) == string(trust.Certificates[0].Certificate[0]) || c.Commissioning.ObserverLeaf == cfg.ReaderLeaf || scope.BirthClientLeaf == cfg.ReaderLeaf {
			return dirinventory.ErrIncomplete
		}
		slice := strings.TrimPrefix(c.Platform.DaemonDevicePin.CgroupPath, "/sys/fs/cgroup")
		if slice == c.Platform.DaemonDevicePin.CgroupPath || filepath.Dir(slice) != "/" || !strings.HasSuffix(slice, ".slice") {
			return dirinventory.ErrIncomplete
		}
		h := dirphysicalinventory.Route{Commission: dircustody.InitialHostCommission{Scope: scope, ServerSPKI: hex.EncodeToString(pin[:]), ObserverLeaf: c.Commissioning.ObserverLeaf}, Onboard: onboard, Root: c.StateDirectory, Storage: c.Storage.ReservationDir, Backing: c.Storage.BackingDirectory, Mount: c.Storage.SourceDirectory, Slice: slice, NativeSHA: c.Policy.NativeSHA256, StageSHA: c.Policy.LauncherSHA256, LXCVersion: route.LXCVersion, Source: s, WriterKey: key}
		h.OwnerPublic, err = hex.DecodeString(route.OwnerPublic)
		if err != nil || len(h.OwnerPublic) != ed25519.PublicKeySize || !filepath.IsAbs(route.OwnerJournal) || filepath.Clean(route.OwnerJournal) != route.OwnerJournal {
			return dirinventory.ErrIncomplete
		}
		h.OwnerJournal = route.OwnerJournal
		for _, p := range []string{route.Custody.TLS.Key, route.Custody.TLS.Certificate, route.Custody.TLS.CA} {
			if live && managedgarm.ValidateSupervisorFilePath(p) != nil {
				return dirinventory.ErrIncomplete
			}
		}
		ct, err := securefiles.LoadTLS(route.Custody.TLS)
		if err != nil {
			return err
		}
		custodian, err := dircustody.NewCommissionedClient(route.Custody.Endpoint, route.CustodyPrivateAddress, route.Custody.Pin, ct)
		if err != nil {
			return err
		}
		h.CustodyStatus = custodian.Status

		host.Routes = append(host.Routes, h)
	}
	var handler http.Handler
	if mode == "inventory-recovery" {
		if len(recoveryPath) != 1 || recoveryPath[0] == "" {
			return dirinventory.ErrIncomplete
		}
		authPath := recoveryPath[0]
		if managedgarm.ValidateSupervisorFilePath(authPath) != nil {
			return dirinventory.ErrIncomplete
		}
		authRaw, err := securefiles.Read(authPath, admission.PostTerminalProofMaxBytes)
		var auth admission.PostTerminalRecoveryAuthorization
		if err != nil || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(authRaw), &auth, admission.PostTerminalProofMaxBytes) != nil {
			return dirinventory.ErrIncomplete
		}
		g, ok := auth.Graph(time.Now().UTC())
		if !ok || g.Host != cfg.Host || g.HostIdentitySHA256 != cfg.Machine ||
			len(host.Routes) != 1 || g.CollectorConfigPath != path || g.CollectorAuthorizationPath != authPath {
			return dirinventory.ErrIncomplete
		}
		if g.PoolID != host.Routes[0].Commission.Scope.PoolID {
			return dirinventory.ErrIncomplete
		}
		check := func(ctx context.Context) error {
			if !auth.Valid(time.Now().UTC()) || !auth.LocalCentralFloorMatches() || managedgarm.ValidateSupervisorFilePath(path) != nil ||
				managedgarm.ValidateSupervisorFilePath(authPath) != nil {
				return dirinventory.ErrIncomplete
			}
			b, err := securefiles.Read(authPath, admission.PostTerminalProofMaxBytes)
			if err != nil || !bytes.Equal(authRaw, b) {
				return dirinventory.ErrIncomplete
			}
			raw, err := securefiles.Read(path, 1<<20)
			if err != nil {
				return dirinventory.ErrIncomplete
			}
			digest := sha256.Sum256(raw)
			if hex.EncodeToString(digest[:]) != g.InventoryConfigSHA256 {
				return dirinventory.ErrIncomplete
			}
			boot, err := nativecapsule.CommissioningBootID(cfg.Machine)
			if err != nil || boot != g.BootID {
				return dirinventory.ErrIncomplete
			}
			rt := host.Routes[0]
			claim := rt.Commission
			claim.BootID = boot
			birth, ok := auth.Plan.Next.PendingBirthScope(g.PoolID)
			if !ok {
				return dirinventory.ErrIncomplete
			}
			review := auth.Plan.HostReview(g.PoolID, birth)
			// This external, immutable host floor ties the embedded original
			// plan and both original enrolled signer authorities to local state.
			status, err := dircustody.ReadHostCommissionRenewalStatus(ctx, rt.Root, rt.Storage, rt.Source.HandoffDirectory, rt.Onboard, claim, review)
			if err != nil || !status.Installed || status.FloorSHA256 != g.HostReviewSHA256 || status.SuccessorSHA256 != g.HostReviewSHA256 {
				return dirinventory.ErrIncomplete
			}
			return nil
		}
		if err := check(ctx); err != nil {
			return err
		}
		host.Recovery, host.RecoveryValid = g, check
		handler, err = dirinventory.RecoveryHandler(cfg.ReaderLeaf, g.Digest(), host.Inventory)
	} else {
		if len(recoveryPath) != 0 && (len(recoveryPath) != 1 || recoveryPath[0] != "") {
			return dirinventory.ErrIncomplete
		}
		handler, err = dirinventory.Handler(cfg.ReaderLeaf, host.Inventory)
	}
	if err != nil {
		return err
	}
	if mode == "inventory-check-unborn" {
		if cfg.Enabled || managedgarm.ValidateSupervisorFilePath(path) != nil {
			return dirinventory.ErrIncomplete
		}
		return host.CheckUnbornMedia(ctx)
	}
	if !live {
		return host.CheckMediaRoutes()
	}
	trust.ClientCAs = trust.RootCAs
	trust.ClientAuth = tls.RequireAndVerifyClientCert
	trust.MinVersion = tls.VersionTLS13
	trust.MaxVersion = tls.VersionTLS13
	trust.SessionTicketsDisabled = true
	server := http.Server{Addr: cfg.Listen, TLSConfig: trust, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	err = server.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func discoverInventory(ctx context.Context, path string) error {
	if os.Geteuid() != 0 || managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dirinventory.ErrIncomplete
	}
	var cfg inventoryConfig
	if err := load(path, &cfg); err != nil {
		return err
	}
	rules, err := dirphysicalinventory.DiscoverServices(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rules)
}
