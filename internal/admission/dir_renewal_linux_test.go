//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

type pairedRenewalFixture struct {
	boots     map[string]string
	rotated   atomic.Bool
	expires   time.Time
	previous  map[string]string
	installed map[string]tls.Certificate
	request   DIRRenewalRequest
	stock     stockidentity.Configuration
	observe   []func() DormantBirthLaneEvidence
}

// Issue short-lived historical certificates while the pair is still
// unactivated. Retain the service keys, never the old issuer keys.
func (f *pairedRenewalFixture) issue(t *testing.T, scopes []Tier1BirthScope) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	f.expires = now.Add(10 * time.Second)
	f.request.Readers = map[string]RenewalInventoryPin{}
	f.request.RecipeSHA = evidenceDigest([]byte("fixture recipe"))
	f.request.InstallationSHA = evidenceDigest([]byte("fixture installation"))
	f.previous = map[string]string{}
	f.installed = map[string]tls.Certificate{}
	key := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	spec := Tier1ActivationSpec{BirthScopes: scopes}
	for role, field := range renewalRoles(&spec) {
		dir := t.TempDir()
		c := RenewalCertificate{Role: role, Previous: filepath.Join(dir, "old"), PreviousCA: filepath.Join(dir, "old-ca"),
			Installed: filepath.Join(dir, "new"), InstalledCA: filepath.Join(dir, "new-ca")}
		usage := x509.ExtKeyUsageClientAuth
		switch strings.Split(role, "/")[0] {
		case "writer", "owner-server", "custody", "guardian":
			usage = x509.ExtKeyUsageServerAuth
		}
		service := key()
		makePair := func(until time.Time, leafPath, rootPath string) tls.Certificate {
			issuer := key()
			write := func(path string, tmpl, parent *x509.Certificate, pub any) *x509.Certificate {
				der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, issuer)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
					t.Fatal(err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				return cert
			}
			ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: role + " issuer"},
				NotBefore: now, NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			root := write(rootPath, ca, ca, issuer.Public())
			leaf := write(leafPath, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: role},
				NotBefore: now, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, root, service.Public())
			return tls.Certificate{Certificate: [][]byte{leaf.Raw, root.Raw}, PrivateKey: service, Leaf: leaf}
		}
		old := makePair(f.expires, c.Previous, c.PreviousCA)
		f.previous[role] = evidenceDigest(old.Leaf.Raw)
		f.installed[role] = makePair(now.Add(time.Hour), c.Installed, c.InstalledCA)
		f.request.Certificates = append(f.request.Certificates, c)
		if field != nil {
			*field = f.previous[role]
		}
	}
	for i := range scopes {
		scopes[i].Scope.BirthClientLeaf = scopes[i].BirthClientLeaf
	}
}

// Keep the enrolled commissioner and inventory server keys. Only
// the current client pin is accepted by each disposable handler.
func (f *pairedRenewalFixture) lane(t *testing.T, b Tier1BirthScope, native tls.Certificate, comm, observer, inventory, reader *tls.Config, initial http.Handler) DormantBirthLaneEvidence {
	t.Helper()
	sc := b.Scope
	pool := sc.PoolID
	if boot := f.boots[pool]; boot != "" {
		b.BootID = boot
	}
	leaf := func(role string) string { return evidenceDigest(f.installed[role+"/"+pool].Leaf.Raw) }
	sc.OwnerClientLeaf, sc.OwnerServerLeaf, sc.BirthClientLeaf = leaf("owner-client"), leaf("owner-server"), leaf("birth")
	serve := func(role string, server, client *tls.Config, handler http.Handler) (string, *tls.Config) {
		cert := f.installed[role+"/"+pool]
		ca, err := x509.ParseCertificate(cert.Certificate[1])
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(handler)
		s.TLS = server.Clone()
		s.TLS.ClientCAs = server.ClientCAs.Clone()
		s.TLS.ClientCAs.AddCert(ca)
		s.StartTLS()
		t.Cleanup(s.Close)
		c := client.Clone()
		c.Certificates = []tls.Certificate{cert}
		return s.URL, c
	}
	h, err := dircommission.Handler(sc, leaf("observer"), b.CommissionerSPKI, native, func(context.Context) (string, error) {
		return b.BootID, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	url, cc := serve("observer", comm, observer, h)
	ih, err := dirinventory.Handler(leaf("reader"), func(context.Context) (dirinventory.Observation, error) {
		return dirinventory.Observation{Host: sc.Host, HostIdentitySHA256: sc.HostIdentitySHA256, BootID: b.BootID, Generations: []dirinventory.Generation{}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, ic := serve("reader", inventory, reader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !f.rotated.Load() {
			initial.ServeHTTP(w, r)
			return
		}
		ih.ServeHTTP(w, r)
	}))
	server, err := x509.ParseCertificate(inventory.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	spki := evidenceDigest(server.RawSubjectPublicKeyInfo)
	f.request.Readers[pool] = RenewalInventoryPin{EndpointSHA: evidenceDigest([]byte(endpoint)), ServerSPKI: spki}
	f.observe = append(f.observe, func() DormantBirthLaneEvidence {
		seal, err := dircommission.Observe(t.Context(), url, b.CommissionerSPKI, cc, sc)
		if err != nil {
			t.Fatal(err)
		}
		client, err := dirinventory.NewClient(dirinventory.ClientConfig{Host: sc.Host, HostIdentitySHA256: sc.HostIdentitySHA256, Endpoint: endpoint, ServerSPKI: spki}, ic)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		physical, err := client.ObserveEmpty(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return DormantBirthLaneEvidence{Commission: seal, Physical: physical, PhysicalEndpoint: endpoint, PhysicalServerSPKI: spki}
	})
	// Use the same pinned endpoint at commissioning and after reboot.
	client, err := dirinventory.NewClient(dirinventory.ClientConfig{Host: sc.Host, HostIdentitySHA256: sc.HostIdentitySHA256, Endpoint: endpoint, ServerSPKI: spki}, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	physical, err := client.ObserveEmpty(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return DormantBirthLaneEvidence{Physical: physical, PhysicalEndpoint: endpoint, PhysicalServerSPKI: spki}
}

func signRenewalFixture(t *testing.T, key ed25519.PrivateKey, w DIRRenewalWitness) DIRRenewalWitness {
	t.Helper()
	w.Signature = ""
	raw, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	w.Signature = hex.EncodeToString(ed25519.Sign(key, append([]byte("dir-old-writer-fenced-empty-queue-installed/v1\x00"), raw...)))
	return w
}

func TestPairedDormantRenewal(t *testing.T) {
	ctx := t.Context()
	var f pairedRenewalFixture
	s, act, path, identity, _ := dormantBirthWriter(t, &f)
	defer s.Close()
	if !time.Now().Before(f.expires) {
		t.Fatal("historical certificates expired before activation completed")
	}
	policy, err := s.BrokerPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := sqliteSnapshot(t, s)
	// Use real expiry. No test clock, historical TLS connection or modified
	// verification time is used to recover the pair.
	time.Sleep(time.Until(f.expires) + time.Millisecond)
	for _, cert := range f.request.Certificates {
		old, err := readRenewalCertificate(cert.Previous)
		if err != nil || time.Now().Before(old.NotAfter) {
			t.Fatal("old credential still valid", err)
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchor := "/etc/garm-tier1-renewal-" + act.Spec.LineageID
	seal := "/etc/garm-tier1-sealed-" + act.Spec.LineageID
	platform := map[string]string{}
	records := renewalRecords(func(path string) ([]byte, error) {
		raw, ok := platform[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(raw), nil
	})
	plan, err := records.planDormant(s, ctx, f.request)
	if err != nil || plan.Original.PayloadHash != act.PayloadHash || plan.Authority.Generation != 1 || plan.NextGeneration != 2 {
		t.Fatal("plan after expiry", err)
	}
	if len(before.Audit) == 0 || before.Audit[0].Sequence != plan.LastAudit {
		t.Fatal("plan advanced the journal")
	}
	slices.Reverse(f.request.Certificates)
	again, err := records.planDormant(s, ctx, f.request)
	if err != nil || again.Digest() != plan.Digest() {
		t.Fatal("certificate order changed plan", err)
	}
	incomplete := f.request
	incomplete.Certificates = incomplete.Certificates[1:]
	if _, err := records.planDormant(s, ctx, incomplete); err == nil {
		t.Fatal("partial installation accepted")
	}
	witness := DIRRenewalWitness{Plan: plan.Digest(), Fence: evidenceDigest([]byte("independent fence")),
		Queue: evidenceDigest([]byte("empty queue")), Installed: plan.InstallationSHA, Observed: time.Now().Unix()}
	sign := func(w DIRRenewalWitness) DIRRenewalWitness { return signRenewalFixture(t, key, w) }
	witness = sign(witness)
	platform[anchor] = witness.Plan
	if records.authorize(plan, witness) == nil {
		t.Fatal("missing independent verifier accepted")
	}
	platform["/etc/garm-tier1-fence-ed25519"] = hex.EncodeToString(pub)
	stale := witness
	stale.Observed -= 90
	unknown := plan
	unknown.NextGeneration = 3
	if records.authorize(plan, sign(stale)) == nil || records.authorize(unknown, witness) == nil {
		t.Fatal("stale approval or wrong generation accepted")
	}
	denyOpen := func(id string) {
		t.Helper()
		db, err := records.openActive(ctx, path, identity, id, true)
		if err == nil {
			db.Close()
			t.Fatal("writer crossed renewal floor")
		}
	}
	denyOpen(act.Spec.WriterAuthorityID)
	if err := records.authorize(plan, witness); err != nil {
		t.Fatal(err)
	}
	f.rotated.Store(true)
	// All reads follow the independent fence and use new TLS challenges.
	stock, err := stockidentity.ObserveEmptyManagedInventory(ctx, f.stock)
	if err != nil {
		t.Fatal(err)
	}
	var lanes []DormantBirthLaneEvidence
	for _, observe := range f.observe {
		l := observe()
		l.Pool = stock.Pool(l.Commission.Scope().PoolID)
		lanes = append(lanes, l)
	}
	wrong := slices.Clone(lanes)
	wrong[0].Physical = lanes[1].Physical
	if err := records.applyDormant(s, ctx, f.request, witness, wrong, stock); err == nil {
		t.Fatal("physical evidence accepted for another host")
	}
	// Lose the independent anchor at the in-transaction floor check after
	// writing the new generation. All effects must roll back together.
	reads := 0
	interrupted := renewalRecords(func(path string) ([]byte, error) {
		if path == anchor {
			reads++
			if reads > 1 {
				return nil, os.ErrNotExist
			}
		}
		return records(path)
	})
	if err := interrupted.applyDormant(s, ctx, f.request, witness, lanes, stock); !errors.Is(err, ErrRenewal) || reads != 2 {
		t.Fatal("did not reach late interruption", reads, err)
	}
	if current := sqliteSnapshot(t, s); !reflect.DeepEqual(current.Audit, before.Audit) || current.Allocated.Global != before.Allocated.Global {
		t.Fatal("failed renewal left durable effects")
	}
	if err := records.applyDormant(s, ctx, f.request, witness, lanes, stock); err != nil {
		t.Fatal("one committed transition required", err)
	}
	if err := records.applyDormant(s, ctx, f.request, witness, lanes, stock); err == nil {
		t.Fatal("replayed renewal")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	denyOpen(plan.Next.WriterAuthorityID)
	offline, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer offline.Close()
	receipt, err := records.read(offline, ctx)
	if err != nil || receipt.Plan.Digest() != plan.Digest() || receipt.Witness.Signature != witness.Signature {
		t.Fatal("lost response could not be reconciled", err)
	}
	if err := offline.Close(); err != nil {
		t.Fatal(err)
	}
	platform[seal] = evidenceDigest([]byte("different receipt"))
	denyOpen(plan.Next.WriterAuthorityID)
	platform[seal] = receipt.Digest()
	denyOpen(act.Spec.WriterAuthorityID)
	reopened, err := records.openActive(ctx, path, identity, plan.Next.WriterAuthorityID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next, authority, err := reopened.LookupTier1Activation(ctx)
	if err != nil || next.PayloadHash != act.PayloadHash || next.RecordSequence != act.RecordSequence ||
		authority.Generation != 2 || !authority.GrantsPaused || authority.LastOperationSeq != plan.LastAudit+1 ||
		authority.AuthorityID != plan.Next.WriterAuthorityID || !reflect.DeepEqual(next.Spec, plan.Next) {
		t.Fatal("renewed projection or original activation changed", err)
	}
	for _, b := range act.Spec.BirthScopes {
		current, ok := next.Spec.PendingBirthScope(b.Scope.PoolID)
		if !ok || !tier1RoleAuthorized(next, Tier1RoleBirth, current.BirthClientLeaf) || tier1RoleAuthorized(next, Tier1RoleBirth, b.BirthClientLeaf) ||
			current.Scope.Host != b.Scope.Host || current.Scope.RepositoryID != b.Scope.RepositoryID || current.Resources != b.Resources {
			t.Fatal("birth authority or scope mismatch")
		}
	}
	if tier1RoleAuthorized(next, Tier1RoleOperator, act.Spec.OperatorClientLeaf) || !tier1RoleAuthorized(next, Tier1RoleOperator, plan.Next.OperatorClientLeaf) {
		t.Fatal("operator renewal mismatch")
	}
	if p, err := reopened.BrokerPolicy(ctx); err != nil || !reflect.DeepEqual(policy, p) {
		t.Fatal("dormant policy changed", err)
	}
	after := sqliteSnapshot(t, reopened)
	if after.Ready || after.Allocated.Global != before.Allocated.Global || len(after.Audit) != len(before.Audit)+1 ||
		after.Audit[0].Kind != renewalAudit || !reflect.DeepEqual(after.Audit[1:], before.Audit) {
		t.Fatal("renewal changed intake, charges or prior audit")
	}
}

func TestPairedDormantRenewalRejectsPendingHandover(t *testing.T) {
	ctx := t.Context()
	var f pairedRenewalFixture
	s, act, _, _, _ := dormantBirthWriter(t, &f)
	defer s.Close()
	records := renewalRecords(func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if _, err := records.planDormant(s, ctx, f.request); err != nil {
		t.Fatal("advance planning refused", err)
	}
	id := func(value string) string { return evidenceDigest([]byte(value)) }
	env := Tier1WriterEnvelope{OperationID: id("operation"), Generation: 1, Role: Tier1RoleOperator,
		CallerFingerprint: act.Spec.OperatorClientLeaf, RequestDigest: id("request")}
	if _, _, _, err := s.PrepareActiveTier1Handover(ctx, env, id("handover"), 1, id("another writer")); err != nil {
		t.Fatal(err)
	}
	state := sqliteSnapshot(t, s)
	if _, err := records.planDormant(s, ctx, f.request); err == nil {
		t.Fatal("pending handover superseded")
	}
	if !reflect.DeepEqual(state.Audit, sqliteSnapshot(t, s).Audit) {
		t.Fatal("rejected plan changed the journal")
	}
}

func TestPairedRebootRenewal(t *testing.T) {
	ctx := t.Context()
	_, scopes := dormantTestScopes()
	f := pairedRenewalFixture{boots: rebootFixtureBoots(scopes)}
	s, act, path, identity, original := dormantBirthWriter(t, &f)
	defer s.Close()
	in, _, _ := rebootFixtureHistory(t, s, act, original)
	f.request.Reboot = &in
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform := map[string]string{"/etc/garm-tier1-fence-ed25519": hex.EncodeToString(pub)}
	records := renewalRecords(func(path string) ([]byte, error) {
		raw, ok := platform[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(raw), nil
	})
	plan, err := records.planReboot(s, ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	platform["/etc/garm-tier1-renewal-"+act.Spec.LineageID] = plan.Digest()
	permit := signRenewalFixture(t, key, DIRRenewalWitness{
		Plan: plan.Digest(), Fence: fleetHash("fenced"), Queue: fleetHash("initial queue"),
		Installed: plan.InstallationSHA, Observed: time.Now().Unix(),
	})
	if err := records.fenceReboot(s, ctx, f.request, permit); err != nil {
		t.Fatal(err)
	}
	first, err := records.beginReboot(s, ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// A crash during collection requires a fresh barrier on the same plan.
	db, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	view, err := records.preflight(db, ctx, in)
	if err != nil || view.Route != "fenced_installation" {
		t.Fatalf("lost staged fence %v %v", view.Refusals, err)
	}
	f.rotated.Store(true)
	barrier, err := records.beginReboot(db, ctx, f.request)
	if err != nil || barrier.Epoch != first.Epoch+1 || barrier.Challenge == first.Challenge {
		t.Fatal("barrier not advanced", err)
	}
	apply := func(observed, signed RebootChallenge) error {
		t.Helper()
		// Witness times have second precision and must follow the barrier.
		time.Sleep(time.Until(observed.Began.Truncate(time.Second).Add(time.Second)))
		w := permit
		w.Observed = time.Now().Unix()
		w.Post = rebootFixtureEvidence(plan, signed)
		w.Queue = fleetHash("queue/" + signed.Challenge)
		w = signRenewalFixture(t, key, w)
		if err := records.authorize(plan, w); err != nil {
			t.Fatal(err)
		}
		stock, err := stockidentity.ObserveEmptyManagedInventory(ctx, f.stock)
		if err != nil {
			t.Fatal(err)
		}
		var lanes []DormantBirthLaneEvidence
		for _, observe := range f.observe {
			lane := observe()
			lane.Pool = stock.Pool(lane.Commission.Scope().PoolID)
			lanes = append(lanes, lane)
		}
		return records.apply(db, ctx, f.request, w, lanes, stock)
	}
	if err := apply(barrier, first); err == nil {
		t.Fatal("superseded challenge accepted")
	}
	retry, err := records.beginReboot(db, ctx, f.request)
	if err != nil || retry.Epoch != barrier.Epoch+1 || retry.Challenge == barrier.Challenge {
		t.Fatal("retry reused an earlier challenge", err)
	}
	barrier = retry
	if err := apply(barrier, barrier); err != nil {
		t.Fatal(err)
	}
	receipt, err := records.read(db, ctx)
	if err != nil || receipt.Witness.Post == nil || receipt.Witness.Post.Barrier != barrier {
		t.Fatal("missing durable challenge", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	platform["/etc/garm-tier1-sealed-"+act.Spec.LineageID] = receipt.Digest()
	writer, err := records.openActive(ctx, path, identity, plan.Next.WriterAuthorityID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	next, auth, err := writer.LookupTier1Activation(ctx)
	if err != nil || !auth.GrantsPaused || auth.Generation != 2 || auth.LastOperationSeq != barrier.Head+1 ||
		next.PayloadHash != act.PayloadHash || !reflect.DeepEqual(next.Spec, plan.Next) {
		t.Fatal("renewed writer lost its paused generation or enrollment", err)
	}
	state := sqliteSnapshot(t, writer)
	for _, b := range next.Spec.BirthScopes {
		h := state.Config.Hosts[b.Scope.Host]
		if state.Ready || h.Healthy || h.Mode != "disabled" || b.BootID != in.Boots[b.Scope.PoolID] {
			t.Fatal("old boot or active intake after reboot recovery")
		}
	}
}
