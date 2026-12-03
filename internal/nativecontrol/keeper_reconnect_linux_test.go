//go:build linux

package nativecontrol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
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
