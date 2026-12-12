package writeranchor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func repeated(char string) string { return strings.Repeat(char, 64) }

func fixture(t *testing.T) (string, Binding, Head, *Store) {
	t.Helper()
	p := t.TempDir()
	if e := os.Chmod(p, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(p, "custodian.db")
	b := Binding{Authority: repeated("a"), Scope: repeated("b"), Lineage: repeated("c")}
	first := Head{Epoch: 1, CheckpointSHA256: repeated("d")}
	if e := Initialize(t.Context(), path, b, first); e != nil {
		t.Fatal(e)
	}
	s, e := Open(t.Context(), path, b, true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return path, b, first, s
}

func TestCustodianRetainsOriginalHoldAndExactCommit(t *testing.T) {
	ctx := t.Context()
	path, b, first, admin := fixture(t)
	read, e := Open(ctx, path, b, false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = read.Close() })
	if got, e := read.Published(ctx); e != nil || got != first {
		t.Fatalf("wrong genesis: %+v %v", got, e)
	}
	if e := Initialize(ctx, path, b, first); e == nil {
		t.Fatal("initializer adopted an existing custodian")
	}
	a := Advance{RequestID: repeated("1"), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated("e")}}
	if e := read.Prepare(ctx, a); !errors.Is(e, ErrUnavailable) {
		t.Fatal("remote read store can prepare", e)
	}
	if e := admin.Prepare(ctx, a); e != nil {
		t.Fatal(e)
	}
	if _, e := read.Published(ctx); !errors.Is(e, ErrHeld) {
		t.Fatal("held advance leaked old head", e)
	}
	restarted, e := Open(ctx, path, b, true)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if held, e := restarted.Original(ctx, a.RequestID); e != nil || held.State != "held" || held.Advance != a {
		t.Fatalf("original hold lost on reopen: %+v %v", held, e)
	}
	wrong := a
	wrong.RequestID = repeated("2")
	if e := restarted.Commit(ctx, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("different request cleared hold", e)
	}
	if e := restarted.Prepare(ctx, wrong); !errors.Is(e, ErrHeld) {
		t.Fatal("parallel next request replaced hold", e)
	}
	// Fail after the production head CAS in a real SQLite transaction, before
	// any receipt write; no schema or production failure hook is substituted.
	err := restarted.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, v Status) error {
		if v.Pending == nil || *v.Pending != a || v.Head != a.Previous {
			return ErrConflict
		}
		if err := compareAndAdvanceHead(ctx, tx, a); err != nil {
			return err
		}
		return ErrUncertain
	})
	if !errors.Is(err, ErrUncertain) {
		t.Fatal("interruption escaped", err)
	}
	if _, e := read.Published(ctx); !errors.Is(e, ErrHeld) {
		t.Fatal("failed receipt cleared hold or published head", e)
	}
	if v, e := read.Inspect(ctx); e != nil || v.Head != first || v.Pending == nil || *v.Pending != a {
		t.Fatalf("atomic rollback lost original hold: %+v %v", v, e)
	}
	if e := restarted.Commit(ctx, a); e != nil {
		t.Fatal(e)
	}
	if e := restarted.Commit(ctx, a); !errors.Is(e, ErrConflict) {
		t.Fatal("committed advance was replayed", e)
	}
	if got, e := read.Published(ctx); e != nil || got != a.Next {
		t.Fatalf("exact successor not published: %+v %v", got, e)
	}
	if got, e := read.Original(ctx, a.RequestID); e != nil || got.State != "committed" || got.Advance != a {
		t.Fatalf("original transaction receipt unavailable: %+v %v", got, e)
	}
	wrong = Advance{RequestID: a.RequestID, Previous: a.Next, Next: Head{Epoch: 3, CheckpointSHA256: repeated("f")}}
	if e := admin.Prepare(ctx, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal("old request ID accepted at later epoch", e)
	}
	third := wrong
	third.RequestID = repeated("4")
	if e := admin.Prepare(ctx, third); e != nil {
		t.Fatal(e)
	}
	if e := admin.Commit(ctx, third); e != nil {
		t.Fatal(e)
	}
	if old, e := read.Original(ctx, a.RequestID); e != nil || old.Advance != a || old.State != "committed" {
		t.Fatalf("older retained chain receipt refused: %+v %v", old, e)
	}
}

func TestCustodianCompareAndSetAcrossOwners(t *testing.T) {
	ctx := t.Context()
	path, b, first, s1 := fixture(t)
	s2, e := Open(ctx, path, b, true)
	if e != nil {
		t.Fatal(e)
	}
	defer s2.Close()
	var wg sync.WaitGroup
	reports := make(chan error, 2)
	start := make(chan struct{})
	for i, s := range []*Store{s1, s2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			reports <- s.Prepare(ctx, Advance{RequestID: repeated(fmt.Sprint(i + 5)), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated(fmt.Sprint(i + 7))}})
		}()
	}
	close(start)
	wg.Wait()
	close(reports)
	wins, holds := 0, 0
	for e := range reports {
		if e == nil {
			wins++
		}
		if errors.Is(e, ErrHeld) {
			holds++
		}
	}
	if wins != 1 || holds != 1 {
		t.Fatalf("CAS did not admit exactly one durable hold: wins=%d holds=%d", wins, holds)
	}
}

func leaf(t *testing.T, in *tls.Config) *x509.Certificate {
	t.Helper()
	p, e := x509.ParseCertificate(in.Certificates[0].Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func endpoint(t *testing.T, s *Store, readTrust *tls.Config, serverTrust *tls.Config) (string, <-chan error, *http.Server) {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	svc, e := NewReaderServer(l.Addr().String(), s, serverTrust, CheckpointKey(leaf(t, readTrust)))
	if e != nil {
		_ = l.Close()
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- svc.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = svc.Close(); <-done })
	return "https://" + l.Addr().String(), done, svc
}

func TestCustodianFreshPinnedMTLSAndNoWriteRoute(t *testing.T) {
	ctx := t.Context()
	path, b, first, admin := fixture(t)
	read, e := Open(ctx, path, b, false)
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	seed, reader, other := testsupport.NativeTLS(t, http.NotFoundHandler())
	serverTrust := &tls.Config{RootCAs: reader.RootCAs, Certificates: seed.TLS.Certificates}
	address, _, _ := endpoint(t, read, reader, serverTrust)
	config := ClientConfig{Endpoint: address, Binding: b, CustodianSPKISHA256: CheckpointKey(leaf(t, serverTrust)), ExpectedEpoch: 1}
	client, e := NewClient(config, reader)
	if e != nil {
		t.Fatal(e)
	}
	if e := client.Verify(ctx, b.Lineage, first.CheckpointSHA256); e != nil {
		t.Fatal("real mTLS anchor read", e)
	}
	if client.SeparateRoleKeys(leaf(t, reader)) || client.SeparateRoleKeys(leaf(t, serverTrust)) || !client.SeparateRoleKeys(leaf(t, other)) {
		t.Fatal("anchor role reuse accepted or distinct role refused")
	}
	wrong, e := NewClient(config, other)
	if e != nil {
		t.Fatal(e)
	}
	if e := wrong.Verify(ctx, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unreviewed CA-valid client admitted", e)
	}
	wrongPin := config
	wrongPin.CustodianSPKISHA256 = repeated("1")
	wrong, e = NewClient(wrongPin, reader)
	if e != nil {
		t.Fatal(e)
	}
	if e := wrong.Verify(ctx, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrUnavailable) {
		t.Fatal("CA-valid substituted server admitted", e)
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, address+route, nil)
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set(challengeHeader, repeated("f"))
	res, e := client.http.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatal("remote POST accepted")
	}
	a := Advance{RequestID: repeated("3"), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated("e")}}
	if e := admin.Prepare(ctx, a); e != nil {
		t.Fatal(e)
	}
	if e := client.Verify(ctx, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrHeld) {
		t.Fatal("held custodian accepted old startup", e)
	}
	if e := admin.Commit(ctx, a); e != nil {
		t.Fatal(e)
	}
	if e := client.Verify(ctx, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrConflict) {
		t.Fatal("older exact pin accepted after newer independent epoch", e)
	}
	config.ExpectedEpoch = 2
	current, e := NewClient(config, reader)
	if e != nil {
		t.Fatal(e)
	}
	if e := current.Verify(ctx, b.Lineage, a.Next.CheckpointSHA256); e != nil {
		t.Fatal(e)
	}
}

type expiredTimer struct {
	context.Context
	deadline time.Time
}

func (e expiredTimer) Deadline() (time.Time, bool) { return e.deadline, true }

func TestCustodianRejectsReplayedChallengeAndExpiredCaller(t *testing.T) {
	ctx := t.Context()
	_, b, first, _ := fixture(t)
	var requests atomic.Int32
	seed, reader, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		raw, _ := json.Marshal(response{Protocol: Protocol, Binding: b, Head: first, Challenge: repeated("9")})
		_, _ = w.Write(raw)
	}))
	server := &tls.Config{Certificates: seed.TLS.Certificates}
	client, e := NewClient(ClientConfig{Endpoint: seed.URL, Binding: b, CustodianSPKISHA256: CheckpointKey(leaf(t, server)), ExpectedEpoch: 1}, reader)
	if e != nil {
		t.Fatal(e)
	}
	if e := client.Verify(expiredTimer{Context: ctx, deadline: time.Now().Add(-time.Millisecond)}, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrUnavailable) {
		t.Fatal("known-expired outer deadline crossed into transport", e)
	}
	if e := client.Verify(ctx, b.Lineage, first.CheckpointSHA256); !errors.Is(e, ErrConflict) {
		t.Fatal("valid TLS authenticated old response was accepted", e)
	}
	if requests.Load() != 1 {
		t.Fatalf("wrong requests reached fixed read: %d", requests.Load())
	}
}

func TestCustodianRefusesChangedAuthoritySchemaBeforeReadingOrAdvancing(t *testing.T) {
	for _, tc := range []struct{ name, q string }{
		{"missing immutable trigger", "DROP TRIGGER advance_delete"},
		{"missing unique hold index", "DROP INDEX advance_one_hold"},
		{"extra schema", "CREATE TABLE extra(value TEXT) STRICT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			path, b, old, admin := fixture(t)
			if _, e := admin.db.ExecContext(ctx, tc.q); e != nil {
				t.Fatal(e)
			}
			if s, e := Open(ctx, path, b, false); s != nil || !errors.Is(e, ErrUnavailable) {
				t.Fatalf("unsupported authority schema read: %v", e)
			}
			a := Advance{RequestID: repeated("2"), Previous: old, Next: Head{Epoch: 2, CheckpointSHA256: repeated("e")}}
			if e := admin.Prepare(ctx, a); !errors.Is(e, ErrUnavailable) {
				t.Fatal("held writer failed to recheck required installed schema", e)
			}
		})
	}
}

func TestCustodianPrivateAddressSpace(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9444", "[::1]:9444", "192.168.1.11:9444", "[fd00::2]:9444", "100.80.1.7:9444"} {
		if !literalHostPort(addr) {
			t.Fatalf("private or loopback address refused: %s", addr)
		}
	}
	for _, addr := range []string{"203.0.113.18:9444", "[2001:db8::1]:9444", "[::]:9444", "[::ffff:127.0.0.1]:9444", "192.168.1.1:09444", "remote.example:9444"} {
		if literalHostPort(addr) {
			t.Fatalf("nonprivate or noncanonical target accepted: %s", addr)
		}
	}
}

// A separate owner's BEGIN IMMEDIATE can outlast one SQLite busy interval.
// The waiting owner must observe the committed hold within its request budget.
func TestCustodianContendedPrepareReadsDurableWinner(t *testing.T) {
	ctx := t.Context()
	path, b, first, winner := fixture(t)
	waiter, err := Open(ctx, path, b, true)
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.Close()
	held := Advance{RequestID: repeated("5"), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated("7")}}
	other := Advance{RequestID: repeated("6"), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated("8")}}
	tx, err := winner.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO advances VALUES(?,?,?,?,?,'held')", held.Next.Epoch, held.RequestID, held.Previous.Epoch, held.Previous.CheckpointSHA256, held.Next.CheckpointSHA256); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- waiter.Prepare(ctx, other) }()
	select {
	case err := <-result:
		t.Fatalf("premature outcome before writer released lock: %v", err)
	case <-time.After(450 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrHeld) {
		t.Fatalf("competing prepare: %v", err)
	}
	got, err := waiter.Inspect(ctx)
	if err != nil || got.Pending == nil || *got.Pending != held || got.Head != first {
		t.Fatalf("winner changed: %+v %v", got, err)
	}
}

func TestCustodianContendedPrepareDeadlineLeavesNoHold(t *testing.T) {
	path, b, first, owner := fixture(t)
	waiter, err := Open(t.Context(), path, b, true)
	if err != nil {
		t.Fatal(err)
	}
	defer waiter.Close()
	tx, err := owner.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	a := Advance{RequestID: repeated("5"), Previous: first, Next: Head{Epoch: 2, CheckpointSHA256: repeated("7")}}
	if err := waiter.Prepare(ctx, a); !errors.Is(err, ErrUnavailable) || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("prepare must respect the shorter deadline: %v %v", err, ctx.Err())
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	got, err := owner.Inspect(t.Context())
	if err != nil || got.Pending != nil || got.Head != first {
		t.Fatalf("timeout changed durable state: %+v %v", got, err)
	}
}
