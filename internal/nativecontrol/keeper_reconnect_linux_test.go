//go:build linux

package nativecontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestKeeperReconnectCheckpointBindsBothRolesAndExactCharge(t *testing.T) {
	pins := keeperEpochPins{
		scope: testOwnerEpochScope(), scopeHash: strings.Repeat("1", 64), incarnation: strings.Repeat("2", 64),
	}
	binding := writeranchor.Binding{Authority: strings.Repeat("3", 64), Scope: strings.Repeat("4", 64), Lineage: strings.Repeat("5", 64)}
	ledger := strings.Repeat("6", 64)
	charge := [32]byte{7}
	want, err := keeperReconnectDigest(pins, binding, 1, ledger, 11, charge)
	if err != nil || !hash(want) {
		t.Fatal("closed local checkpoint would not encode", err)
	}
	if again, err := keeperReconnectDigest(pins, binding, 1, ledger, 11, charge); err != nil || again != want {
		t.Fatal("checkpoint commitment not deterministic", err)
	}
	for _, name := range []string{"owner-scope", "owner-incarnation", "authority", "scope", "anchor-lineage", "ledger-lineage", "epoch", "domain-sequence", "charge"} {
		t.Run(name, func(t *testing.T) {
			p, b, l, d, n, native := pins, binding, ledger, charge, uint64(1), int64(11)
			switch name {
			case "owner-scope":
				p.scopeHash = strings.Repeat("8", 64)
			case "owner-incarnation":
				p.incarnation = strings.Repeat("8", 64)
			case "authority":
				b.Authority = strings.Repeat("8", 64)
			case "scope":
				b.Scope = strings.Repeat("8", 64)
			case "anchor-lineage":
				b.Lineage = strings.Repeat("8", 64)
			case "ledger-lineage":
				l = strings.Repeat("8", 64)
			case "epoch":
				n++
			case "domain-sequence":
				native++
			case "charge":
				d[0]++
			}
			if got, err := keeperReconnectDigest(p, b, n, l, native, d); err != nil || got == want {
				t.Fatal("material checkpoint change was not bound", err)
			}
		})
	}
	if out, err := keeperReconnectDigest(pins, binding, 1, binding.Lineage, 11, charge); out != "" || !errors.Is(err, ErrControl) {
		t.Fatal("same-lineage anchor accepted")
	}
	if out, err := keeperReconnectDigest(pins, binding, 1, ledger, 11, [32]byte{}); out != "" || !errors.Is(err, ErrControl) {
		t.Fatal("missing charge accepted")
	}

	before := keeperEpochReply{keeperEpochVersion, pins.scopeHash, pins.incarnation, strings.Repeat("a", 64)}
	after := before
	after.Nonce = strings.Repeat("b", 64)
	if !sameKeeperReconnectOwner(pins, before, after) || sameKeeperReconnectOwner(pins, before, before) {
		t.Fatal("owner bracket did not require two distinct challenges")
	}
	after.Incarnation = strings.Repeat("c", 64)
	if sameKeeperReconnectOwner(pins, before, after) {
		t.Fatal("different owner incarnation passed")
	}
}

func TestKeeperReconnectRefusesRoleReuseAndUnpreparedCharge(t *testing.T) {
	f := keeperEpochTestSetup(t)
	_, ownerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, claimKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner, claim := ownerEpochTestRole(t, ownerKey, 11), ownerEpochTestRole(t, claimKey, 12)
	e := f.enrollment
	e.scope.serverLeaf, e.scope.serverSPKI = fingerprint(owner), ownerEpochLeafKey(owner)
	e.scope.claimLeaf, e.scope.claimSPKI = fingerprint(claim), ownerEpochLeafKey(claim)
	epoch := optionalLocalOwnerEpoch(e.scope, owner, claim)
	e.scope, e.incarnation = epoch.scope, epoch.incarnation

	// A literal endpoint is not contacted during construction. The real
	// unprepared SQLite source below must veto before any transport read.
	reader, err := newKeeperEpochReader("https://127.0.0.1:1", e, f.reader)
	if err != nil {
		t.Fatal(err)
	}
	anchorDER := keeperCertDER(f.listener)
	cert, err := x509.ParseCertificate(anchorDER)
	if err != nil {
		t.Fatal(err)
	}
	scope := admission.OfflineStockV2CheckpointScope{
		LineageFingerprint: strings.Repeat("6", 64), Host: keeperReconnectTestHost(e.scope.domain),
	}
	budget := admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 2}
	initial := admission.Config{Global: budget, MaxObservationAge: time.Hour,
		Hosts: map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"host"}}}}
	store, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "keeper-ledger.db"), initial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	binding := writeranchor.Binding{Authority: strings.Repeat("3", 64), Scope: strings.Repeat("4", 64), Lineage: strings.Repeat("5", 64)}
	conf := keeperReconnectConfiguration{
		enrollment: e, ownerServerDER: keeperCertDER(owner), ownerClaimDER: keeperCertDER(claim), checkpoint: scope,
		domainSequence: 11,
		anchor: writeranchor.ClientConfig{Endpoint: "https://127.0.0.1:2", Binding: binding,
			CustodianSPKISHA256: writeranchor.CheckpointKey(cert), ExpectedEpoch: 1},
		anchorTLS: f.unknown,
	}
	// Anchor server is not allowed to reuse the existing keeper listener
	// key. Match the trace to other independently pinned local roles too.
	if got, err := newKeeperReconnectComparison(reader, store, conf); got != nil || !errors.Is(err, ErrControl) {
		t.Fatal("keeper listener key reused as anchor server", err)
	}
	_, anchorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	genuineAnchor := ownerEpochTestRole(t, anchorKey, 14)
	anchorCert, err := x509.ParseCertificate(keeperCertDER(genuineAnchor))
	if err != nil {
		t.Fatal(err)
	}
	conf.anchor.CustodianSPKISHA256 = writeranchor.CheckpointKey(anchorCert)
	bad := conf
	bad.anchorTLS = f.reader
	if got, err := newKeeperReconnectComparison(reader, store, bad); got != nil || !errors.Is(err, ErrControl) {
		t.Fatal("keeper reader key reused as anchor reader", err)
	}
	bad = conf
	bad.ownerClaimDER = bad.ownerServerDER
	if got, err := newKeeperReconnectComparison(reader, store, bad); got != nil || !errors.Is(err, ErrControl) {
		t.Fatal("caller-supplied substitute owner claim certificate accepted", err)
	}
	comp, err := newKeeperReconnectComparison(reader, store, conf)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := comp.compare(t.Context()); got != (keeperReconnectObservation{}) || !errors.Is(err, ErrControl) {
		t.Fatal("unprepared real ledger produced a reconnect comparison", err)
	}
}

func keeperReconnectTestHost(domain string) admission.HostBinding {
	base := "garm-owned-domain/v1\x00" + domain
	return admission.HostBinding{Host: "host", Sequence: 10,
		OriginFingerprint: nativeidentity.Fingerprint([]byte(base)),
		ScopeFingerprint:  nativeidentity.Fingerprint([]byte(base + "\x00default"))}
}

func TestKeeperReconnectBindsChargeToOriginalNativeEnrollment(t *testing.T) {
	owner := testOwnerEpochScope()
	host := keeperReconnectTestHost(owner.domain)
	scope := admission.OfflineStockV2CheckpointScope{Host: host, Authority: admission.StockProviderAuthority{Controller: "controller"}}
	record := admission.NativeDomainBinding{Sequence: 11, EnrolledAt: time.Unix(1, 0), Spec: admission.NativeDomainSpec{
		Controller: scope.Authority.Controller, Host: host.Host, HostBindingSequence: host.Sequence,
		DomainID: owner.domain, PolicyDigest: owner.policy, OwnerServerLeaf: owner.serverLeaf, OwnerClientLeaf: owner.claimLeaf,
	}}
	if !keeperReconnectDomainMatches(record, 11, scope, owner) {
		t.Fatal("same immutable enrollment and host did not match")
	}
	if keeperReconnectDomainMatches(record, 12, scope, owner) {
		t.Fatal("different independently pinned enrollment sequence matched")
	}
	for _, bad := range []func(*admission.NativeDomainSpec){
		func(b *admission.NativeDomainSpec) { b.HostBindingSequence++ },
		func(b *admission.NativeDomainSpec) { b.PolicyDigest = strings.Repeat("7", 64) },
		func(b *admission.NativeDomainSpec) { b.DomainID = strings.Repeat("7", 64) },
		func(b *admission.NativeDomainSpec) { b.OwnerClientLeaf = b.OwnerServerLeaf },
	} {
		changed := record
		bad(&changed.Spec)
		if keeperReconnectDomainMatches(changed, 11, scope, owner) {
			t.Fatal("drifted immutable domain binding matched")
		}
	}
	scope.Host = keeperReconnectTestHost(strings.Repeat("7", 64))
	if keeperReconnectDomainMatches(record, 11, scope, owner) {
		t.Fatal("charged allocation under a different native origin matched")
	}
}

func TestKeeperReconnectChargeRequiresBothFreshObservations(t *testing.T) {
	charge := [32]byte{1}
	other := [32]byte{2}
	zero := [32]byte{}
	if !sameFreshKeeperReconnectCharge(charge, charge, charge) ||
		sameFreshKeeperReconnectCharge(charge, zero, charge) ||
		sameFreshKeeperReconnectCharge(charge, charge, zero) ||
		sameFreshKeeperReconnectCharge(charge, charge, other) ||
		sameFreshKeeperReconnectCharge(zero, zero, zero) {
		t.Fatal("matching re-read extended expired or missing charge evidence")
	}
}

func TestKeeperReconnectRechecksActualCustodianAfterRereading(t *testing.T) {
	for _, mode := range []string{"unchanged", "held", "advanced", "cancelled", "first-charge-expired-in-final-read", "second-charge-expired-in-final-read"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "anchor.db")
			b := writeranchor.Binding{Authority: strings.Repeat("a", 64), Scope: strings.Repeat("b", 64), Lineage: strings.Repeat("c", 64)}
			head := writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("d", 64)}
			if err := writeranchor.Initialize(t.Context(), path, b, head); err != nil {
				t.Fatal(err)
			}
			admin, err := writeranchor.Open(t.Context(), path, b, true)
			if err != nil {
				t.Fatal(err)
			}
			defer admin.Close()
			read, err := writeranchor.Open(t.Context(), path, b, false)
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()

			seed, readerTLS, _ := testsupport.NativeTLS(t, http.NotFoundHandler())
			serverTLS := &tls.Config{RootCAs: readerTLS.RootCAs, Certificates: seed.TLS.Certificates}
			key := func(cfg *tls.Config) string {
				t.Helper()
				cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
				if err != nil {
					t.Fatal(err)
				}
				return writeranchor.CheckpointKey(cert)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			server, err := writeranchor.NewReaderServer(listener.Addr().String(), read, serverTLS, key(readerTLS))
			if err != nil {
				t.Fatal(err)
			}
			handler := server.Handler
			var queries atomic.Int32
			var expiredCharge atomic.Int32
			server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if queries.Add(1) == 2 {
					// Change local validity only in flight. The real
					// custodian still returns the same head.
					switch mode {
					case "first-charge-expired-in-final-read":
						expiredCharge.Store(1)
					case "second-charge-expired-in-final-read":
						expiredCharge.Store(2)
					}
				}
				handler.ServeHTTP(w, r)
			})
			done := make(chan struct{})
			go func() { defer close(done); _ = server.ServeTLS(listener, "", "") }()
			defer func() {
				_ = server.Close()
				<-done
			}()
			client, err := writeranchor.NewClient(writeranchor.ClientConfig{
				Endpoint: "https://" + listener.Addr().String(), Binding: b,
				CustodianSPKISHA256: key(serverTLS), ExpectedEpoch: head.Epoch,
			}, readerTLS)
			if err != nil {
				t.Fatal(err)
			}

			parent, stop := context.WithCancel(t.Context())
			defer stop()
			ctx, cancel, alive := keeperEpochBudget(parent)
			defer cancel()
			comparison := &keeperReconnectComparison{anchor: client, binding: b}
			charge := [32]byte{1}
			err = comparison.verifyAnchorBracket(ctx, alive, head.CheckpointSHA256, func() error {
				if got := queries.Load(); got != 1 {
					t.Fatalf("local read not bracketed by the first actual witness check: %d", got)
				}
				switch mode {
				case "cancelled":
					stop()
				case "held", "advanced":
					advance := writeranchor.Advance{
						RequestID: strings.Repeat("e", 64), Previous: head,
						Next: writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("f", 64)},
					}
					if err := admin.Prepare(ctx, advance); err != nil {
						t.Fatal(err)
					}
					if mode == "advanced" {
						if err := admin.Commit(ctx, advance); err != nil {
							t.Fatal(err)
						}
					}
				}
				return nil
			}, func() bool {
				first, second := charge, charge
				switch expiredCharge.Load() {
				case 1:
					first = [32]byte{}
				case 2:
					second = [32]byte{}
				}
				return sameFreshKeeperReconnectCharge(charge, first, second)
			})
			wantQueries := int32(2)
			if mode == "cancelled" {
				wantQueries = 1
			}
			if got := queries.Load(); got != wantQueries || (mode == "unchanged" && err != nil) ||
				(mode != "unchanged" && !errors.Is(err, ErrControl)) {
				t.Fatalf("custodian bracket: got %d queries (want %d), error %v", got, wantQueries, err)
			}
		})
	}
}
