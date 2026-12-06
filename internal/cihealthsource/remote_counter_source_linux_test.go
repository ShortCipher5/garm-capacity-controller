//go:build linux

package cihealthsource

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
)

func TestRemoteOwnerCounterSourceFailsClosedOnMissingProofAndPreservesZero(t *testing.T) {
	start := time.Now().UTC().Add(-20 * time.Second).Truncate(time.Second)
	window := [2]time.Time{start, start.Add(6 * time.Second)}
	env := setupUsageCollect(t)
	env.github.setWindow(window)
	env.seed(t, window)

	// Missing owner client / ledger / registration fails closed.
	c := NewRemoteProviderJobCollector(env.cycleHist, env.store, env.scope, env.garm, RemoteOwnerUsageRequest{})
	if reason := c.Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("empty remote request not refused: %q", reason)
	}

	// Non-nil client/ledger with zero/unregistered NativeCounterRegistration fails closed.
	c2 := NewRemoteProviderJobCollector(env.cycleHist, env.store, env.scope, env.garm, RemoteOwnerUsageRequest{
		Owner:        &nativecontrol.CounterWindowClient{},
		Ledger:       &admission.SQLiteStore{},
		Registration: admission.NativeCounterRegistration{},
		Completion:   demandrepair.ExactJobCompletion{},
	})
	if reason := c2.Collect(t.Context(), env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("unregistered remote request not refused: %q", reason)
	}

	// Canceled context fails closed.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if reason := c2.Collect(canceled, env.cursor, env.job, env.rowID, 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("canceled remote collection not refused: %q", reason)
	}

	// Verify measured zero vs missing projection helper.
	zero := uint64(0)
	if v := remoteResourceValue(&zero); !v.Known || v.Value != 0 {
		t.Fatalf("measured zero lost: %+v", v)
	}
	if v := remoteResourceValue(nil); v.Known || v.Value != 0 {
		t.Fatalf("missing metric converted to known: %+v", v)
	}

	// Verify runner digest binds epoch and row identity.
	row := cihealth.StockRowEvidence{
		SourceIdentity: env.scope.SourceIdentity, ControllerID: env.scope.ControllerID,
		RepositoryID: env.scope.RepositoryID, PoolID: env.scope.PoolID, RowID: env.rowID,
		ProviderName: env.scope.ProviderName, OwnershipFingerprint: env.scope.OwnershipFingerprint,
		AgentID: usageAgentID, ObservedAt: window[1],
	}
	inc := cihealth.StockRunnerIncarnation{
		PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "default",
		InstanceName: usageRunner, UUID: "55555555-5555-4555-8555-555555555555",
		Generation: "66666666-6666-4666-8666-666666666666", BootID: "77777777-7777-4777-8777-777777777777",
		ProcessStartTicks: 42, StartedAt: start.Add(-time.Minute),
	}
	d1 := remoteRunnerDigest(inc, row)
	inc2 := inc
	inc2.ProcessStartTicks++
	if d1 == remoteRunnerDigest(inc2, row) {
		t.Fatal("runner digest insensitive to process epoch")
	}
	row2 := row
	row2.RowID = "99999999-9999-4999-8999-999999999999"
	if d1 == remoteRunnerDigest(inc, row2) {
		t.Fatal("runner digest insensitive to row replacement")
	}
}
