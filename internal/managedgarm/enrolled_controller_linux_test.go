package managedgarm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestEnrolledRecoveryProcessRestart(t *testing.T) {
	g := initialControllerURLGeneration{PassthroughGeneration: strings.Repeat("a", 64)}
	record := recoveryRecord{Observation: enrolledObservation{Generation: g, PlanSHA256: strings.Repeat("b", 64)}}
	review := strings.Repeat("c", 64)
	if dir := os.Getenv("PILOT_TEST_RESTART"); dir != "" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		f := &bootstrapFiles{root, uint32(os.Geteuid())}
		lock, err := lockProviderTransition(f)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		calls := 0
		_ = commitRecovery(f, record, review, func() error {
			calls++
			if calls == 2 {
				os.Exit(23)
			}
			return nil
		})
		t.Fatal("did not interrupt")
	}
	_, f := enrollmentFixture(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestEnrolledRecoveryProcessRestart$")
	cmd.Env = append(os.Environ(), "PILOT_TEST_RESTART="+f.root.Name())
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatal("child did not reach durable intent", err)
	}
	lock, err := lockProviderTransition(f)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if l, err := lockProviderTransition(f); err == nil {
		l.Close()
		t.Fatal("parallel recovery")
	}
	ok := func() error { return nil }
	changed := record
	changed.Observation.PlanSHA256 = review
	if commitRecovery(f, changed, review, ok) == nil || commitRecovery(f, record, review, func() error { return ErrBoundary }) == nil {
		t.Fatal("changed or unverified replay")
	}
	if err := commitRecovery(f, record, review, ok); err != nil {
		t.Fatal(err)
	}
	if commitRecovery(f, record, review, ok) == nil {
		t.Fatal("terminal replay")
	}
	record.Observation.Generation.PassthroughGeneration = review
	if f.create("native-pools-enable-0-ack.json", "orphan") != nil || commitRecovery(f, record, review, ok) == nil {
		t.Fatal("ambiguous enable")
	}
}

func TestSuccessorIdentityAndStockHistory(t *testing.T) {
	r, _, _, _, _, _, _, _ := initialURLReviewFixture(t)
	g := r.Generation
	old := initialStockZeroObservation{ControllerUUID: g.ControllerUUID, StockID: g.StockID, NamespaceInode: g.NamespaceInode, NamespaceDev: g.NamespaceDev, BootID: g.BootID, ContainerStarts: g.Starts, PassthroughGeneration: g.PassthroughGeneration}
	if freshSuccessor(old, g) {
		t.Fatal("same generation")
	}
	g.PassthroughGeneration = strings.Repeat("4", 64)
	g.Starts = [3]uint64{5, 6, 7}
	if freshSuccessor(old, g) {
		t.Fatal("old namespace")
	}
	g.NamespaceInode++
	g.Namespace = "net:[124]"
	if !freshSuccessor(old, g) {
		t.Fatal("restarted generation refused")
	}
	for i := range g.Starts {
		v := g
		v.Starts[i] = old.ContainerStarts[i]
		if freshSuccessor(old, v) {
			t.Fatal("mixed process generation")
		}
	}
	g.ControllerUUID = g.BootID
	if freshSuccessor(old, g) {
		t.Fatal("controller drift")
	}
	for _, bad := range []string{"", initialJobsPath, initialScaleSetJobsPath, "/api/v1/organizations", "/api/v1/gitea/credentials"} {
		err := pilotHistoryEmpty(context.Background(), func(_ context.Context, m, path string, _ any, collection bool) ([]byte, error) {
			if m != "GET" {
				t.Fatal("mutation")
			}
			if path == bad {
				return []byte("[{}]"), nil
			}
			if !collection {
				return []byte(`{"current_page":1,"total_count":0,"pages":0,"results":[]}`), nil
			}
			return []byte("[]"), nil
		})
		if (err == nil) != (bad == "") {
			t.Fatal(bad, err)
		}
	}
}

func TestEnrolledReviewRequiresIndependentQuiescence(t *testing.T) {
	r, ca, certs, evidence, _, _, _, _ := initialURLReviewFixture(t)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	initial := encode(map[string]any{"generation": r.Generation, "fresh_empty_stock_evidence_sha256": r.FreshEmptyStockEvidenceSHA256, "fresh_stock_proof": initialFreshProofFixture(r.Generation)})
	raw, sig, _, err := SignOfflineRouteReview(key, initial, evidence, certs, ca, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := r.Generation
	g.PassthroughGeneration = strings.Repeat("7", 64)
	g.Starts = [3]uint64{8, 9, 10}
	g.NamespaceInode++
	for role, b := range evidence {
		var e initialControllerURLRouteEvidence
		if json.Unmarshal(b, &e) != nil {
			t.Fatal(role)
		}
		e.Generation = g
		evidence[role] = encode(e)
	}
	o := enrolledObservation{Generation: g, Initial: hashBytes(raw), PlanSHA256: strings.Repeat("5", 64), LineageID: strings.Repeat("6", 64)}
	o.Pair.IDs = [2]string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}
	w := admission.PilotWriterObservation{DormantPools: o.Pair.IDs[:], ObservedAt: time.Now().UTC(), Status: admission.Tier1ActiveStatusReport{State: "dormant", LineageID: o.LineageID}}
	sign := func(w admission.PilotWriterObservation) bool {
		signed, detached, err := SignEnrolledReview(key, encode(o), encode(w), evidence, raw, sig)
		var review initialCurrentControllerRouteReview
		return err == nil && ed25519.Verify(pub, signed, detached) && json.Unmarshal(signed, &review) == nil && review.Pilot != nil && review.Pilot.Observation == o
	}
	if !sign(w) {
		t.Fatal("recovery review")
	}
	_, f := enrollmentFixture(t)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	var original initialControllerURLReview
	if json.Unmarshal(raw, &original) != nil {
		t.Fatal("initial")
	}
	intent := initialControllerURLIntent{Review: original, ReviewSHA256: o.Initial, ReviewerSPKISHA256: hashBytes(der)}
	if f.create("initial-controller-urls-intent.json", intent) != nil {
		t.Fatal("intent")
	}
	signed, detached, err := SignEnrolledReview(key, encode(o), encode(w), evidence, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) {
		if err := f.root.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("controller-url-review-public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	put(o.reviewPrefix()+"review.json", signed)
	put(o.reviewPrefix()+"review.sig", detached)
	put(o.reviewPrefix()+"writer.json", encode(w))
	for role, b := range evidence {
		put(o.reviewPrefix()+role+"-evidence.json", b)
	}
	if pin, _, err := enrolledApproval(f, o); err != nil || pin != hashBytes(signed) {
		t.Fatal("signed file protocol", err)
	}
	changed := o
	changed.RelayListener = o.PlanSHA256
	if _, _, err := enrolledApproval(f, changed); err == nil {
		t.Fatal("changed relay")
	}
	put(o.reviewPrefix()+"writer.json", []byte("{}"))
	if _, _, err := enrolledApproval(f, o); err == nil {
		t.Fatal("replaced status")
	}
	o.Enable = true
	if sign(w) {
		t.Fatal("recovery approval reused")
	}
	w.DormantPools = nil
	w.Status = admission.Tier1ActiveStatusReport{State: "grants_paused", Activated: true, GrantsPaused: true, Generation: 1, LineageID: o.LineageID, ControllerID: g.ControllerUUID, GroupCharged: map[string]int64{"shared": 0}}
	if !sign(w) {
		t.Fatal("enable review")
	}
	for _, mutate := range []func(*admission.PilotWriterObservation){
		func(v *admission.PilotWriterObservation) { v.Status.ActiveGrantCount++ },
		func(v *admission.PilotWriterObservation) { v.Status.HeldChargeCount++ },
		func(v *admission.PilotWriterObservation) { v.Status.PendingOperationCount++ },
		func(v *admission.PilotWriterObservation) { v.Status.GrantsPaused = false },
		func(v *admission.PilotWriterObservation) { v.Status.LineageID = o.PlanSHA256 },
		func(v *admission.PilotWriterObservation) { v.ObservedAt = v.ObservedAt.Add(-16 * time.Minute) },
	} {
		v := w
		mutate(&v)
		if sign(v) {
			t.Fatal("unsafe writer accepted")
		}
	}
}

func TestReviewedTransitionRequiresSameCompletedPair(t *testing.T) {
	e, f := enrollmentFixture(t)
	c := reviewStockConfig(t)
	c.ExpectedGeneration = strings.Repeat("a", 64)
	relay := StockEgressBinding{Config: c, ExpectedListener: strings.Repeat("b", 64), RelayExecutableSHA256: strings.Repeat("c", 64)}
	o := enrolledObservation{Generation: initialControllerURLGeneration{PassthroughGeneration: e.Generation}, Pair: poolPair{IDs: [2]string{e.ControllerID, "11111111-1111-4111-8111-111111111111"}}, LineageID: strings.Repeat("d", 64)}
	if err := commitRecovery(f, recoveryRecord{o, relay}, strings.Repeat("e", 64), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	o.Enable = true
	o.TransitionSHA256 = strings.Repeat("f", 64)
	next := relay
	next.Config.WriterEndpoint = c.Listen[:strings.LastIndex(c.Listen, ":")] + ":19440"
	next.Config.OwnerAEndpoint = c.Listen[:strings.LastIndex(c.Listen, ":")] + ":19443"
	next.Config.OwnerBEndpoint = c.Listen[:strings.LastIndex(c.Listen, ":")] + ":19444"
	next.Config.IngressPeer = c.Listen[:strings.LastIndex(c.Listen, ":")]
	if checkRecovery(f, o, next) == nil {
		t.Fatal("no transition claim")
	}
	if err := f.root.WriteFile("stock-egress-transition-"+c.ExpectedGeneration, []byte(o.TransitionSHA256+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkRecovery(f, o, next); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*enrolledObservation){
		func(v *enrolledObservation) { v.Pair.IDs[0] = v.Pair.IDs[1] },
		func(v *enrolledObservation) { v.TransitionSHA256 = e.Generation },
		func(v *enrolledObservation) { v.Generation.PIDs[0]++ },
		func(v *enrolledObservation) { v.LineageID = e.Generation },
	} {
		bad := o
		change(&bad)
		if checkRecovery(f, bad, next) == nil {
			t.Fatal("accepted changed enrollment")
		}
	}
	if !onlyExpectedAttempts(f, e) {
		t.Fatal("original rejected")
	}
	if f.create("native-repo-unknown-attempt.json", true) != nil || onlyExpectedAttempts(f, e) {
		t.Fatal("unresolved attempt accepted")
	}
}

func TestRetainedJournalExcludesInFlightSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.db")
	lineage, controller := strings.Repeat("a", 64), strings.Repeat("b", 64)
	db, err := sql.Open("sqlite3", path+"?_journal_mode=WAL&_busy_timeout=0")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`PRAGMA application_id=1195593009; PRAGMA user_version=3;
 CREATE TABLE journal_identity(id INTEGER,lineage TEXT);
 CREATE TABLE binding(id INTEGER,identity TEXT);
 CREATE TABLE intents(state TEXT);
 CREATE TABLE audit(id INTEGER);
 INSERT INTO journal_identity VALUES(1,?);
 INSERT INTO binding VALUES(1,?)`, lineage, controller)
	if err != nil || os.Chmod(path, 0600) != nil {
		t.Fatal("journal", err)
	}
	open := func() (*pilotJournal, error) {
		return lockPilotJournal(context.Background(), path, lineage, controller)
	}
	if j, err := lockPilotJournal(context.Background(), path, controller, lineage); err == nil {
		j.close()
		t.Fatal("wrong lineage")
	}
	j, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO intents VALUES('pending')"); err == nil {
		t.Fatal("concurrent mutation")
	}
	j.close()
	if _, err := db.Exec("INSERT INTO intents VALUES('unknown')"); err != nil {
		t.Fatal(err)
	}
	if j, err := open(); err == nil {
		j.close()
		t.Fatal("unresolved journal accepted")
	}
}
