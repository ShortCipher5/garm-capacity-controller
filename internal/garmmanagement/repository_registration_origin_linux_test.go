package garmmanagement

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

type registrationWriterFixture struct {
	scope              registrationOriginScope
	qualified          bool
	creates, reads     int
	created, readback  registrationOriginRow
	createErr, readErr error
	onCreate           func()
	onRead             func(string)
}

func (w *registrationWriterFixture) qualifiedScope() (registrationOriginScope, bool) {
	if w == nil {
		return registrationOriginScope{}, false
	}
	return w.scope, w.qualified
}
func (w *registrationWriterFixture) createOnce(context.Context) (registrationOriginRow, error) {
	w.creates++
	if w.onCreate != nil {
		w.onCreate()
	}
	return w.created, w.createErr
}
func (w *registrationWriterFixture) readExact(_ context.Context, id string) (registrationOriginRow, error) {
	w.reads++
	if w.onRead != nil {
		w.onRead(id)
	}
	return w.readback, w.readErr
}

func originFixture(t *testing.T, j *Journal, remote interface{ ManagementIdentity() string }, alternateLocator ...string) (*demandobserver.RepositoryIdentityReader, registrationOriginScope, *registrationWriterFixture, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	return originFixtureAtAuthority(t, j, remote, "github.example", alternateLocator...)
}

func originFixtureAtAuthority(t *testing.T, j *Journal, remote interface{ ManagementIdentity() string }, authority string, alternateLocator ...string) (*demandobserver.RepositoryIdentityReader, registrationOriginScope, *registrationWriterFixture, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var calls, switchAt atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/repos/team/repo" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-only-read" {
			t.Error("GitHub identity reader exceeded local test scope")
			w.WriteHeader(401)
			return
		}
		id := int64(9007199254740993)
		if n := calls.Add(1); switchAt.Load() != 0 && n >= switchAt.Load() {
			id++
		}
		fmt.Fprintf(w, `{"id":%d,"name":"repo","full_name":"team/repo","owner":{"login":"team","id":99}}`, id)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	ca, key := filepath.Join(dir, "ca"), filepath.Join(dir, "reader")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("fixture-only-read"), 0600); err != nil {
		t.Fatal(err)
	}
	locator := repoID
	if len(alternateLocator) == 1 {
		locator = alternateLocator[0]
	}
	gr := authority
	cfg := demandobserver.Config{Enabled: true, GitHubEndpoint: server.URL, GitHubAuthority: gr, GitHubTokenFile: key, GitHubCAFile: ca,
		Repositories:   []demandrepair.Repository{{GarmID: locator, Host: gr, Owner: "team", Name: "repo"}},
		CheckpointPath: filepath.Join(dir, "unused"), InitialFrom: time.Now().Add(-time.Hour), IntervalSeconds: 60, MaxBackoffSeconds: 90}
	source, err := demandobserver.NewRepositoryIdentityReader(cfg, demandobserver.RepositoryIdentityPin{GarmID: locator, GitHubID: 9007199254740993, Slug: "team/repo"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(source.Close)
	s := registrationOriginScope{Management: remote.ManagementIdentity(), Journal: j.Lineage(), Recipe: strings.Repeat("d", 64),
		GitHubSource: fmt.Sprintf("%x", sha256.Sum256([]byte(server.URL+"\x00"+gr))), Controller: "11111111-1111-4111-8111-111111111111",
		CredentialName: "reviewed-app", ForgeEndpoint: "reviewed-github", CredentialID: 27,
		GitHubID: 9007199254740993, GitHubOwnerID: 99, GitHubHost: gr, Owner: "team", Name: "repo"}
	row := registrationOriginRow{UUID: repoID, Controller: s.Controller, CredentialName: s.CredentialName, ForgeEndpoint: s.ForgeEndpoint,
		Owner: s.Owner, Name: s.Name, CredentialID: s.CredentialID}
	return source, s, &registrationWriterFixture{scope: s, qualified: true, created: row, readback: row}, &calls, &switchAt
}

func TestRepositoryRegistrationOriginRetainsOnlyExactAcknowledgedUUID(t *testing.T) {
	m, j, remote, path := setup(t)
	ctx := t.Context()
	source, scope, w, calls, _ := originFixture(t, j, remote)
	// Inspect the SQL through another real journal handle; this cannot be
	// confused with an uncommitted transaction in the original connection.
	before, err := OpenJournal(path, j.Lineage())
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	observer, err := New(remote, before)
	if err != nil {
		t.Fatal(err)
	}
	w.onCreate = func() {
		pending, err := before.Pending(ctx)
		if err != nil || len(pending) != 1 || pending[0].RequestID != scope.key() || len(pending[0].Result) != 0 {
			t.Fatalf("fixture invoked before committed intent: %+v %v", pending, err)
		}
		var desired registrationOriginIntent
		if json.Unmarshal(pending[0].Desired, &desired) != nil || desired != (registrationOriginIntent{registrationOriginProtocol, scope}) {
			t.Fatal("intent did not pin exact source before dispatch")
		}
		requireRegistrationOriginRecovery(t, observer, registrationOriginMissingAck)
	}
	w.onRead = func(id string) {
		pending, err := before.Pending(ctx)
		if id != w.created.UUID || err != nil || len(pending) != 1 {
			t.Fatalf("readback without exact acknowledgement: %+v %v", pending, err)
		}
		var ack registrationOriginRecord
		if json.Unmarshal(pending[0].Result, &ack) != nil || ack.AcknowledgedGARMUUID != id || ack.MatchingReadbackObserved {
			t.Fatal("UUID not pinned before readback")
		}
		requireRegistrationOriginRecovery(t, observer, registrationOriginNeedsProof)
	}
	got, err := m.registerRepositoryOrigin(ctx, scope, source, w)
	if err != nil || got.AcknowledgedGARMUUID != repoID || !got.MatchingReadbackObserved ||
		w.creates != 1 || w.reads != 1 || calls.Load() != 3 || remote.reads != 0 || remote.writes != 0 {
		t.Fatalf("invalid original acknowledgment: %+v %v", got, err)
	}
	reopened, err := New(remote, before)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := reopened.registerRepositoryOrigin(ctx, scope, source, w)
	if err != nil || replayed != got || w.creates != 1 || w.reads != 1 || calls.Load() != 3 {
		t.Fatalf("confirmed historical read was not exact or retried: %+v %v", replayed, err)
	}
	drift := scope
	drift.Recipe = strings.Repeat("1", 64)
	w.scope = drift
	if _, err := reopened.registerRepositoryOrigin(ctx, drift, source, w); !errors.Is(err, ErrRequestConflict) || calls.Load() != 3 || w.creates != 1 {
		t.Fatal("a drifted recipe did not conflict before additional reads/writes", err)
	}
	audit, err := before.Audit(ctx, 0, 20)
	if err != nil || len(audit) != 3 || audit[0].Kind != "intent_committed" || audit[1].Kind != registrationOriginAckEvent || audit[2].Kind != "confirmed" {
		t.Fatalf("wrong receipt order: %+v %v", audit, err)
	}
}

func TestRepositoryRegistrationOriginRefusesUnqualifiedOrChangedPreflight(t *testing.T) {
	m, j, remote, _ := setup(t)
	ctx := t.Context()
	source, scope, w, calls, switchAt := originFixture(t, j, remote)
	for _, writer := range []registrationOriginWriter{nil, (*registrationWriterFixture)(nil), &registrationWriterFixture{scope: scope, qualified: false}} {
		if _, err := m.registerRepositoryOrigin(ctx, scope, source, writer); !errors.Is(err, errRegistrationOriginUnavailable) || calls.Load() != 0 {
			t.Fatal("unqualified authority performed a request", err)
		}
	}
	status, err := m.Status(ctx)
	if err != nil || status.WriteBlocked {
		t.Fatal("unqualified writer touched the journal", err)
	}
	switchAt.Store(2)
	if _, err := m.registerRepositoryOrigin(ctx, scope, source, w); !errors.Is(err, errRegistrationOriginUnavailable) ||
		w.creates != 0 || w.reads != 0 || calls.Load() != 2 {
		t.Fatal("identity changed after initial review did not stop writer", err)
	}
	status, err = m.Status(ctx)
	if err != nil || status.WriteBlocked {
		t.Fatal("a definitely uncalled writer left an unknown operation", err)
	}
	if _, err := m.registerRepositoryOrigin(ctx, scope, source, w); !errors.Is(err, ErrRequestConflict) || calls.Load() != 2 {
		t.Fatal("definite rejection automatically retried", err)
	}
}

func TestRepositoryRegistrationOriginPossibleWriteHoldsAcrossReopen(t *testing.T) {
	for _, mode := range []string{"lost-ack", "malformed-ack", "changed-readback", "identity-moved-after-ack", "caller-cancelled-after-ack"} {
		t.Run(mode, func(t *testing.T) {
			m, j, remote, path := setup(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source, scope, w, calls, switchAt := originFixture(t, j, remote)
			switch mode {
			case "lost-ack":
				w.createErr = errors.New("uncertain fixture transport")
			case "malformed-ack":
				w.created.ForgeEndpoint = "unreviewed"
			case "changed-readback":
				w.readback.UUID = nextID
			case "identity-moved-after-ack":
				switchAt.Store(3)
			case "caller-cancelled-after-ack":
				w.onCreate = cancel
			}
			got, err := m.registerRepositoryOrigin(ctx, scope, source, w)
			if got != (registrationOriginRecord{}) || !errors.Is(err, ErrOutcomeUnknown) || w.creates != 1 {
				t.Fatalf("ambiguous write reported as successful: %+v %v", got, err)
			}
			journal, err := OpenJournal(path, j.Lineage())
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			again, err := New(remote, journal)
			if err != nil {
				t.Fatal(err)
			}
			wantRecovery := registrationOriginNeedsProof
			if mode == "lost-ack" || mode == "malformed-ack" {
				wantRecovery = registrationOriginMissingAck
			}
			status := requireRegistrationOriginRecovery(t, again, wantRecovery)
			if status.Pending[0].State != "unknown" {
				t.Fatal("unknown did not retain the single writer hold")
			}
			var saved registrationOriginRecord
			exact := repoID
			if mode == "lost-ack" || mode == "malformed-ack" {
				exact = ""
			}
			if json.Unmarshal(status.Pending[0].Result, &saved) != nil || saved.AcknowledgedGARMUUID != exact || saved.MatchingReadbackObserved {
				t.Fatalf("wrong retained acknowledgment: %+v", saved)
			}
			auditBefore, err := journal.Audit(t.Context(), 0, 20)
			if err != nil {
				t.Fatal(err)
			}
			if observed, err := again.ReconcilePending(t.Context()); observed != nil || !errors.Is(err, ErrBlocked) || remote.reads != 0 {
				t.Fatal("an uncertain registration was sent to generic stock recovery", observed, err)
			}
			auditAfter, err := journal.Audit(t.Context(), 0, 20)
			if err != nil || len(auditAfter) != len(auditBefore) {
				t.Fatal("generic recovery recorded a misleading observation", err)
			}
			n := calls.Load()
			if _, err := again.registerRepositoryOrigin(t.Context(), scope, source, w); !errors.Is(err, ErrBlocked) || calls.Load() != n || w.creates != 1 {
				t.Fatal("a possible write attempted another lookup or resend", err)
			}
		})
	}
}

func TestRepositoryRegistrationOriginRejectsAmbiguousHistoricalReceipt(t *testing.T) {
	for _, mode := range []string{"duplicate-ack", "missing-intent-audit", "late-intent-audit", "changed-desired"} {
		t.Run(mode, func(t *testing.T) {
			m, j, remote, _ := setup(t)
			source, scope, w, calls, _ := originFixture(t, j, remote)
			ctx := t.Context()
			if _, err := m.registerRepositoryOrigin(ctx, scope, source, w); err != nil {
				t.Fatal(err)
			}
			id := scope.key()
			var err error
			switch mode {
			case "duplicate-ack":
				_, err = j.db.ExecContext(ctx, "INSERT INTO audit(request_id,kind,recorded_at,observation_json) SELECT request_id,kind,recorded_at,observation_json FROM audit WHERE request_id=? AND kind=?", id, registrationOriginAckEvent)
			case "missing-intent-audit":
				_, err = j.db.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind='intent_committed'", id)
			case "late-intent-audit":
				if _, err = j.db.ExecContext(ctx, "DELETE FROM audit WHERE request_id=? AND kind='intent_committed'", id); err != nil {
					t.Fatal(err)
				}
				_, err = j.db.ExecContext(ctx, "INSERT INTO audit(request_id,kind,recorded_at) VALUES (?,'intent_committed',?)", id, timestamp())
			case "changed-desired":
				_, err = j.db.ExecContext(ctx, "UPDATE intents SET desired_json=? WHERE request_id=?", []byte("{}"), id)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := m.registerRepositoryOrigin(ctx, scope, source, w); got != (registrationOriginRecord{}) || !errors.Is(err, ErrJournal) ||
				w.creates != 1 || w.reads != 1 || calls.Load() != 3 {
				t.Fatalf("malformed historical evidence escaped: %+v %v", got, err)
			}
		})
	}
}

func TestRepositoryRegistrationOriginMarkerDoesNotBlockLegacySettingsRead(t *testing.T) {
	m, j, remote, _ := setup(t)
	ctx := t.Context()
	// Legacy callers may supply the same reason and even choose a request
	// ID identical to the real repository UUID. Their typed before/desired
	// settings must still use the ordinary exact-UUID observation path.
	intent := Intent{RequestID: repoID, Kind: "repository", Target: repoID, Reason: registrationOriginReason, Before: encoded(remote.repo), Desired: encoded(remote.repo)}
	if _, err := j.begin(ctx, intent, fingerprint, fingerprint); err != nil {
		t.Fatal(err)
	}
	if observed, err := m.ReconcilePending(ctx); err != nil || len(observed) != 1 || !observed[0].MatchesDesired || remote.reads != 1 {
		t.Fatal("legacy valid scoped observation suppressed", observed, err)
	}
}

func requireRegistrationOriginRecovery(t *testing.T, m *Manager, want string) Status {
	t.Helper()
	status, err := m.Status(t.Context())
	if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || m.CanResolvePoolIntent(status.Pending[0]) {
		t.Fatalf("expected original writer hold: %v", err)
	}
	if got := m.OverviewRegistrationOriginRecovery(t.Context(), status.Pending[0]); got != want {
		t.Fatalf("want held diagnostic %q, got %q", want, got)
	}
	wire, err := json.Marshal(status)
	if err != nil || bytes.Contains(wire, []byte(want)) {
		t.Fatal("local diagnostic changed supervisor wire", err)
	}
	return status
}

func TestRepositoryRegistrationRecoveryRefusesUnverifiedAckAndKeepsScope(t *testing.T) {
	m, j, remote, _ := setup(t)
	ctx := t.Context()
	source, scope, writer, calls, _ := originFixture(t, j, remote)
	writer.readback.UUID = nextID
	if _, err := m.registerRepositoryOrigin(ctx, scope, source, writer); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	requireRegistrationOriginRecovery(t, m, registrationOriginNeedsProof)
	projected, err := m.RecentScopedIntents(ctx, 26, nil, []string{scope.key()})
	if err != nil || len(projected) != 0 {
		t.Fatal("synthetic request ID exposed scope details through settings history", err)
	}
	before := calls.Load()
	if _, err := j.db.ExecContext(ctx, "UPDATE audit SET observation_json=CAST('{}' AS BLOB) WHERE request_id=? AND kind=?", scope.key(), registrationOriginAckEvent); err != nil {
		t.Fatal(err)
	}
	requireRegistrationOriginRecovery(t, m, registrationOriginUnverified)
	audit, err := j.Audit(ctx, 0, 20)
	if err != nil || len(audit) != 3 || remote.reads != 0 || remote.writes != 0 || calls.Load() != before || writer.creates != 1 || writer.reads != 1 {
		t.Fatal("status changed evidence or performed a request", err)
	}
}

func TestRepositoryRegistrationRecoveryIsOptionalWhenEvidenceFallsOutsideAuditTail(t *testing.T) {
	m, j, remote, _ := setup(t)
	ctx := t.Context()
	source, scope, writer, calls, _ := originFixture(t, j, remote)
	writer.readback.UUID = nextID
	if _, err := m.registerRepositoryOrigin(ctx, scope, source, writer); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	requireRegistrationOriginRecovery(t, m, registrationOriginNeedsProof)
	if _, err := j.db.ExecContext(ctx, `WITH RECURSIVE samples(n) AS (
  SELECT 1 UNION ALL SELECT n+1 FROM samples WHERE n<65
) INSERT INTO audit(request_id,kind,recorded_at)
SELECT ?, 'test_only_unrecognized_event', ? FROM samples`, scope.key(), timestamp()); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	requireRegistrationOriginRecovery(t, m, registrationOriginUnverified)
	if remote.reads != 0 || remote.writes != 0 || calls.Load() != before || writer.creates != 1 || writer.reads != 1 {
		t.Fatal("bounded diagnostic performed a writer or remote read")
	}
}

func TestRegistrationOverviewIdentityBracketRejectsOrdinaryReplacement(t *testing.T) {
	_, journal, _, path := setup(t)
	ctx := t.Context()
	db, err := journal.openOverviewRead()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var lineage string
	if err := db.QueryRowContext(ctx, "SELECT lineage FROM journal_identity WHERE id=1").Scan(&lineage); err != nil ||
		lineage != journal.Lineage() || !journal.overviewReadPathMatches() {
		t.Fatal("fixture could not open exact original overview file", err)
	}
	old := path + ".displaced"
	if err := os.Rename(path, old); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Remove(path)
		if err := os.Rename(old, path); err != nil {
			t.Error(err)
		}
	}()
	if err := os.WriteFile(path, []byte("other inode"), 0600); err != nil {
		t.Fatal(err)
	}
	if journal.overviewReadPathMatches() {
		t.Fatal("post-read identity check accepted replacement")
	}
	if replacement, err := journal.openOverviewRead(); !errors.Is(err, ErrJournal) {
		if replacement != nil {
			replacement.Close()
		}
		t.Fatal("pre-read identity check accepted replacement", err)
	}
}
