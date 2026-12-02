package managedwriter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestProtectedResumeRefusesHeldOrAdvancedIndependentCustodianBeforeStockOpen(t *testing.T) {
	ctx := t.Context()
	originalDir, ownerDir, witnessDir := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{originalDir, ownerDir, witnessDir} {
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	path, lock := filepath.Join(originalDir, "settings.db"), filepath.Join(ownerDir, "writer.lock")
	if e := os.WriteFile(lock, nil, 0600); e != nil {
		t.Fatal(e)
	}
	j, e := garmmanagement.InitializeJournal(path)
	if e != nil {
		t.Fatal(e)
	}
	lineage := j.Lineage()
	if _, e := garmmanagement.New(fixtureCheckpointRemote{}, j); e != nil {
		t.Fatal(e)
	}
	if e := j.Close(); e != nil {
		t.Fatal(e)
	}
	cp, e := garmmanagement.InspectWriterCustody(ctx, path, lineage, lock)
	if e != nil {
		t.Fatal(e)
	}
	owner, e := garmmanagement.OpenWriterCustody(ctx, path, lineage, garmmanagement.WriterCustodyPin{LockPath: lock,
		LockDevice: cp.LockDevice, LockInode: cp.LockInode, JournalDevice: cp.JournalDevice, JournalInode: cp.JournalInode, CheckpointSHA256: cp.CheckpointSHA256})
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	initial := writeranchor.Head{Epoch: 1, CheckpointSHA256: cp.CheckpointSHA256}
	binding := writeranchor.Binding{Authority: strings.Repeat("a", 64), Scope: strings.Repeat("b", 64), Lineage: lineage}
	db := filepath.Join(witnessDir, "high-water.db")
	if e := writeranchor.Initialize(ctx, db, binding, initial); e != nil {
		t.Fatal(e)
	}
	read, e := writeranchor.Open(ctx, db, binding, false)
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	admin, e := writeranchor.Open(ctx, db, binding, true)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close()
	seed, clientTLS, _ := testsupport.NativeTLS(t, http.NotFoundHandler())
	parse := func(conf *tls.Config) *x509.Certificate {
		v, e := x509.ParseCertificate(conf.Certificates[0].Certificate[0])
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	p, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server, e := writeranchor.NewReaderServer(p.Addr().String(), read, &tls.Config{RootCAs: clientTLS.RootCAs, Certificates: seed.TLS.Certificates}, writeranchor.CheckpointKey(parse(clientTLS)))
	if e != nil {
		p.Close()
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(p, "", "") }()
	defer func() { _ = server.Close(); <-done }()
	anchor, e := writeranchor.NewClient(writeranchor.ClientConfig{Endpoint: "https://" + p.Addr().String(),
		Binding: binding, CustodianSPKISHA256: writeranchor.CheckpointKey(parse(seed.TLS)), ExpectedEpoch: 1}, clientTLS)
	if e != nil {
		t.Fatal(e)
	}
	s := &Service{options: Options{ReadOnly: true}, custody: owner, anchor: anchor, journal: owner.Journal(), stopped: true, terminal: make(chan error, 1)}
	defer s.Close()
	if e := s.checkStartupCustody(ctx); e != nil {
		t.Fatal("matching local journal and external durable head did not qualify read-only startup precheck", e)
	}
	advance := writeranchor.Advance{RequestID: strings.Repeat("c", 64), Previous: initial, Next: writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("d", 64)}}
	if e := admin.Prepare(ctx, advance); e != nil {
		t.Fatal(e)
	}
	short, cancel := context.WithCancel(ctx)
	defer cancel()
	if e := s.Resume(short); !errors.Is(e, writeranchor.ErrHeld) {
		t.Fatal("held independent service allowed protected open", e)
	}
	if e := admin.Commit(ctx, advance); e != nil {
		t.Fatal(e)
	}
	if e := s.Resume(ctx); !errors.Is(e, writeranchor.ErrConflict) {
		t.Fatal("newer independent epoch allowed stale protected service", e)
	}
	if !s.stopped || s.server != nil || s.done != nil || s.session != nil {
		t.Fatal("refused anchor published a listener")
	}
	if e := owner.Check(ctx, owner.Journal()); e != nil {
		t.Fatal("external refusal mutated or released local journal", e)
	}
}
