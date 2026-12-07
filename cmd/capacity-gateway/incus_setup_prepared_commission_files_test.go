package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestPreparedCommissionFilesRereadPinnedRoles(t *testing.T) {
	observer, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	approver, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	f := preparedConfiguredCommissionFiles{
		record: filepath.Join(base, "record"), instObserverKey: filepath.Join(base, "observer"),
		operatorApproverKey: filepath.Join(base, "approver"),
		instObserverSHA256:  fmtPreparedLeafDigest(observer), operatorApproverSHA256: fmtPreparedLeafDigest(approver),
	}
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(f.record, []byte("synthetic untrusted, not a signed approval"))
	put(f.instObserverKey, observer)
	put(f.operatorApproverKey, approver)
	pins := incussetup.PreparedConfiguredCommissioningPins{
		TargetID: "clean-1", ProfileID: "stock-1", SetupDigest: strings.Repeat("a", 64),
		InterpreterSHA256: strings.Repeat("b", 64), RootCustodySHA256: strings.Repeat("c", 64),
		ExecutionEnvelopeSHA256: strings.Repeat("d", 64),
	}
	scope := preparedConfiguredScope{attempt: admission.IncusSetupAttempt{Target: pins.TargetID, Digest: pins.SetupDigest, Status: "verified"}, der: []byte("synthetic DER")}
	candidate := &preparedConfiguredObserver{id: pins.TargetID, current: func(context.Context) (preparedConfiguredScope, error) { return scope, nil }}
	if _, err := f.source(pins, nil, scope); err == nil {
		t.Fatal("missing protected journal source accepted")
	}
	unbound := scope
	unbound.attempt.Digest = strings.Repeat("e", 64)
	if _, err := f.source(pins, candidate, unbound); err == nil {
		t.Fatal("wrong durable setup digest accepted")
	}
	if _, err := f.source(pins, candidate, scope); err != nil {
		t.Fatal(err)
	}
	rejected := pins
	rejected.OperatorApprover = approver
	if _, err := f.source(rejected, candidate, scope); err == nil {
		t.Fatal("allowed caller-selected trust role")
	}
	ctx := context.Background()
	if got, err := f.readRecord(ctx, observer, approver); err != nil || !bytes.Equal(got, []byte("synthetic untrusted, not a signed approval")) {
		t.Fatal(got, err)
	}
	if err := os.Chmod(f.operatorApproverKey, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.readRecord(ctx, observer, approver); err == nil {
		t.Fatal("unprotected key not withdrawn")
	}
	if err := os.Remove(f.operatorApproverKey); err != nil {
		t.Fatal(err)
	}
	if _, err := f.readRecord(ctx, observer, approver); err == nil {
		t.Fatal("removed key not withdrawn")
	}
	put(f.operatorApproverKey, observer)
	if _, err := f.readRecord(ctx, observer, approver); err == nil {
		t.Fatal("changed/unpinned key not withdrawn")
	}
	put(f.operatorApproverKey, approver)
	if err := os.Remove(f.record); err != nil {
		t.Fatal(err)
	}
	if _, err := f.readRecord(ctx, observer, approver); err == nil {
		t.Fatal("missing signed receipt was treated as current")
	}
	rejectedFiles := f
	rejectedFiles.record = f.instObserverKey
	if _, err := rejectedFiles.source(pins, candidate, scope); err == nil {
		t.Fatal("same record and public-key path accepted")
	}
}
