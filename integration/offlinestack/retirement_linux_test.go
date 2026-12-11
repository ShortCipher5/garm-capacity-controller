//go:build linux

package offlinestack

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// This owner is a protocol double, not evidence of actual STOP/DELETE or absence.
func (o *nativeBridgeOwner) serveRetirement(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/retire-") {
		step := r.URL.Path[strings.LastIndex(r.URL.Path, "/retire-")+8:]
		if o.retirementCalls == nil {
			o.retirementCalls = map[string]int{}
			o.retirementClaims = map[string]admission.NativeRetirementClaim{}
		}
		o.retirementCalls[step]++
		var supplied admission.NativeRetirementIntent
		if json.NewDecoder(r.Body).Decode(&supplied) != nil {
			w.WriteHeader(400)
			return true
		}
		intent, digest, e := o.store.LookupNativeRetirement(r.Context(), o.parent.Envelope.PermitID)
		if e != nil || supplied != intent {
			o.t.Error("wrong retirement intent", e)
			w.WriteHeader(409)
			return true
		}
		claim, e := o.store.ClaimNativeRetirement(r.Context(), o.authority, intent.PermitID, digest, step)
		if e != nil {
			o.t.Error("retirement claim", e)
			w.WriteHeader(409)
			return true
		}
		o.retirementClaims[step] = claim
		o.retirementIntent = intent
		if o.retirementCancel != nil {
			cancel := o.retirementCancel
			o.retirementCancel = nil
			cancel()
			<-r.Context().Done()
			return true
		}
		if o.mode == "retire-"+step+"-ack-lost" {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				o.t.Error(e)
			} else {
				conn.Close()
			}
			return true
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"retirement_claim_id": claim.ID})
		return true
	}
	prefix := "/v1/native/retirement-operations/"
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	id := strings.TrimPrefix(r.URL.Path, prefix)
	evidence := strings.HasSuffix(id, "/evidence")
	id = strings.TrimSuffix(id, "/evidence")
	terminal := strings.HasSuffix(id, "/terminal") || evidence
	id = strings.TrimSuffix(id, "/terminal")
	var claim admission.NativeRetirementClaim
	for _, v := range o.retirementClaims {
		if v.ID == id {
			claim = v
		}
	}
	if claim.ID == "" {
		w.WriteHeader(404)
		return true
	}
	// The protocol owner reports its own retained original. The coordinator
	// independently checks canonical writer history before accepting the
	// response. Never rebuild an owner's diagnostic by rereading the writer.
	intent := o.retirementIntent
	if intent.PermitID != claim.PermitID {
		w.WriteHeader(http.StatusConflict)
		return true
	}
	outcome := "accepted"
	if terminal {
		outcome = "succeeded"
		if o.mode == "retire-"+claim.Step+"-unknown" {
			outcome = "unknown"
		}
	}
	op := "44444444-4444-4444-8444-444444444444"
	if claim.Step == admission.NativeRetireDelete {
		op = "55555555-5555-4555-8555-555555555555"
	}
	record := nativeidentity.RetirementOperationRecord{PermitID: claim.PermitID, IntentDigest: claim.IntentDigest, ClaimID: claim.ID, RequestDigest: claim.RequestDigest, DomainID: intent.DomainID, PolicyDigest: intent.PolicyDigest, NativeName: intent.NativeName, ResourceID: intent.ResourceID, Dataset: intent.Dataset, DatasetGUID: intent.DatasetGUID, Step: claim.Step, OperationID: op, Outcome: outcome}
	if evidence {
		now := time.Now().UTC()
		d := nativeretained.Descriptor{Version: nativeretained.Version, Nonce: r.URL.Query().Get("nonce"), IssuedAt: now, Owner: o.descriptor, Delete: record, Qualification: "retained_observations_only", NamespaceInode: 42, NamespaceTerminated: true, NamespaceObservedAt: now, InstanceAbsent: true, InstanceObservedAt: now, StorageObservedAt: now, RootGUID: "101", RootQuotaBytes: 4096, RootUsedBytes: 1024, RootAvailableBytes: 3072, PoolGUID: "102", PoolLoadGUID: "103", PoolAllocatedBytes: 1024, PoolFreeBytes: 3072, PoolSizeBytes: 4096}
		switch o.mode {
		case "retire-evidence-mismatch":
			d.Delete.ResourceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		case "retire-old-namespace":
			d.NamespaceObservedAt = now.Add(-time.Nanosecond)
		case "retire-old-instance":
			d.InstanceObservedAt = now.Add(-time.Nanosecond)
		case "retire-old-storage":
			d.StorageObservedAt = now.Add(-time.Nanosecond)
		}
		json.NewEncoder(w).Encode(d)
	} else {
		json.NewEncoder(w).Encode(record)
	}
	return true
}

func exerciseRetirement(t *testing.T, f *nativeBridgeFixture, permit string, reopen func()) {
	t.Helper()
	f.config.TerminalTimeout = 10 * time.Second
	if f.owner.mode == "retire-stop-cancel-restart" {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f.owner.mu.Lock()
		f.owner.retirementCancel = cancel
		f.owner.mu.Unlock()
		c, e := nativecontroller.New(context.Background(), f.config)
		if e != nil {
			t.Fatal(e)
		}
		result, e := c.Retire(ctx, permit)
		if !errors.Is(ctx.Err(), context.Canceled) || !errors.Is(e, nativecontroller.ErrUnknown) ||
			result.StopState != "unknown" || result.DeleteState != "" || result.ReleaseAuthorized {
			t.Fatal("did not interrupt the original STOP at its owner acknowledgment", result, e)
		}
		// The owner cancels only after recording the original STOP claim.
		// A pre-POST failure followed by the first STOP after reopen is not
		// a lost-acknowledgment recovery, even if the final POST count is one.
		pendingStop := func() admission.NativeRetirementClaim {
			t.Helper()
			read := t.Context() // Independent of the deliberately cancelled request.
			claim, err := f.s.LookupNativeRetirementClaim(read, permit, admission.NativeRetireStop)
			if err != nil || claim.ID == "" || claim.PermitID != permit {
				t.Fatal("cancelled STOP lacks its durable original claim", err)
			}
			for _, kind := range []string{"accepted", "succeeded", "failed", "unknown"} {
				if _, err := f.s.LookupNativeRetirementReceipt(read, claim.ID, kind); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("cancelled STOP was not unresolved at restart", kind, err)
				}
			}
			if _, err := f.s.LookupNativeRetirementClaim(read, permit, admission.NativeRetireDelete); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("DELETE preceded proof of original STOP", err)
			}
			intent, _, err := f.s.LookupNativeRetirement(read, permit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.s.LookupRelease(read, intent.RequestKey); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("cancelled STOP released capacity", err)
			}
			state, err := f.s.ReadBrokerGrantState(read)
			if err != nil || state.Allocated.Global.Runners != 1 {
				t.Fatal("cancelled STOP lost the retained charge", err)
			}
			return claim
		}
		original := pendingStop()
		reopen()
		if restored := pendingStop(); restored != original {
			t.Fatal("restart changed the original unresolved STOP claim")
		}
	}
	run := func() {
		service, e := nativecontroller.NewRetirementService(context.Background(), nativecontroller.RetirementConfiguration{Store: f.s, Owners: []nativecontroller.Configuration{f.config}, Interval: time.Second})
		if e != nil {
			t.Fatal(e)
		}
		cycle, e := service.Cycle(context.Background())
		if e != nil || cycle.Examined != 1 || cycle.ReleaseAuthorized {
			t.Fatal("automation cycle", cycle, e)
		}
		// A bounded cycle can stop after a durable claim without terminal proof.
		// Recover only that existing history; a permanent unknown/failed receipt
		// is never eligible for this eventual-success assertion.
		for attempt := 0; attempt < 3 && !strings.HasSuffix(f.owner.mode, "-unknown") && cycle.OperationsCompleted == 0; attempt++ {
			found := false
			for _, step := range []string{admission.NativeRetireStop, admission.NativeRetireDelete} {
				claim, err := f.s.LookupNativeRetirementClaim(context.Background(), permit, step)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					t.Fatal("cannot recover uncertain canonical claim", err)
				}
				found = true
				for _, kind := range []string{"failed", "unknown"} {
					if _, err := f.s.LookupNativeRetirementReceipt(context.Background(), claim.ID, kind); !errors.Is(err, sql.ErrNoRows) {
						t.Fatal("irreversible receipt cannot be retried", kind, err)
					}
				}
			}
			if !found {
				t.Fatal("unresolved automation without durable claim", cycle)
			}
			intent, _, err := f.s.LookupNativeRetirement(context.Background(), permit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.s.LookupRelease(context.Background(), intent.RequestKey); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("recovery released charge", err)
			}
			f.owner.mu.Lock()
			excess := f.owner.retirementCalls[admission.NativeRetireStop] > 1 || f.owner.retirementCalls[admission.NativeRetireDelete] > 1
			f.owner.mu.Unlock()
			if excess {
				t.Fatal("recovery already replayed a native POST")
			}
			cycle, e = service.Cycle(context.Background())
			if e != nil || cycle.ReleaseAuthorized {
				t.Fatal("recovery cycle", cycle, e)
			}
		}
		if strings.HasSuffix(f.owner.mode, "-unknown") {
			if cycle.Unresolved != 1 || cycle.OperationsCompleted != 0 {
				t.Fatal("unknown automation", cycle)
			}
		} else if cycle.OperationsCompleted != 1 || cycle.Unresolved != 0 {
			for _, step := range []string{admission.NativeRetireStop, admission.NativeRetireDelete} {
				claim, err := f.s.LookupNativeRetirementClaim(context.Background(), permit, step)
				t.Logf("diagnostic step=%s claim=%s error=%v", step, claim.ID, err)
				if err == nil {
					for _, kind := range []string{"accepted", "succeeded", "failed", "unknown"} {
						receipt, err := f.s.LookupNativeRetirementReceipt(context.Background(), claim.ID, kind)
						t.Logf("diagnostic step=%s kind=%s outcome=%s error=%v", step, kind, receipt.Record.Outcome, err)
					}
				}
			}
			t.Fatal("completed automation", cycle)
		}
		if cycle.OperationsCompleted == 1 {
			wantAvailable, wantUnavailable := 1, 0
			if f.owner.mode == "retire-evidence-mismatch" {
				wantAvailable, wantUnavailable = 0, 1
			}
			if cycle.RetainedDiagnosticsAvailable != wantAvailable || cycle.RetainedDiagnosticsUnavailable != wantUnavailable {
				t.Fatal("diagnostics must not change completed operation accounting", cycle)
			}
		} else if cycle.RetainedDiagnosticsAvailable != 0 || cycle.RetainedDiagnosticsUnavailable != 0 {
			t.Fatal("diagnostics before canonical DELETE success", cycle)
		}
		// Existing direct coordinator assertions below must now recover only durable
		// history, not issue a second STOP/DELETE after the real service cycle.
		c, e := nativecontroller.New(context.Background(), f.config)
		if e != nil {
			t.Fatal(e)
		}
		result, e := c.Retire(context.Background(), permit)
		if result.ReleaseAuthorized {
			t.Fatal("retirement inferred physical release")
		}
		unknown := strings.HasSuffix(f.owner.mode, "-unknown")
		if unknown && e == nil || !unknown && e != nil {
			t.Fatalf("retirement result %+v %v", result, e)
		}
		if f.owner.mode == "retire-stop-unknown" && result.StopState != "unknown" {
			t.Fatal(result)
		}
		if f.owner.mode == "retire-delete-unknown" && (result.StopState != "succeeded" || result.DeleteState != "unknown") {
			t.Fatal(result)
		}
		if !unknown {
			diagnostic, de := c.ObserveRetirementDiagnostics(context.Background(), permit)
			want := f.owner.mode != "retire-evidence-mismatch"
			if (de == nil && diagnostic.Valid()) != want {
				t.Fatal("retained diagnostic binding", de)
			}
		}
		if !unknown && (result.StopState != "succeeded" || result.DeleteState != "succeeded") {
			t.Fatal(result)
		}
	}
	run()
	intent, _, e := f.s.LookupNativeRetirement(context.Background(), permit)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.LookupRelease(context.Background(), intent.RequestKey); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("unexpected release", e)
	}
	reopen()
	run()
	f.owner.mu.Lock()
	defer f.owner.mu.Unlock()
	wantDelete := 1
	if f.owner.mode == "retire-stop-unknown" {
		wantDelete = 0
	}
	if f.owner.retirementCalls[admission.NativeRetireStop] != 1 || f.owner.retirementCalls[admission.NativeRetireDelete] != wantDelete {
		t.Fatalf("retirement replayed or unsafe DELETE: %v", f.owner.retirementCalls)
	}
}

// The fixture supplies valid TLS, nonce, canonical DELETE and accounting.
// Only one observation predates this challenge response. It remains recent
// enough for the ordinary age check, but cannot belong to this sample.
func verifyRetirementRefusesStalePhysicalSamples(t *testing.T, ctx context.Context, f *nativeBridgeFixture, coordinator *nativecontroller.Coordinator, permit string, original stockhandle.Handle) {
	t.Helper()
	intent, _, err := f.s.LookupNativeRetirement(ctx, permit)
	if err != nil {
		t.Fatal(err)
	}
	f.owner.mu.Lock()
	mode := f.owner.mode
	f.owner.mu.Unlock()
	defer func() {
		f.owner.mu.Lock()
		f.owner.mode = mode
		f.owner.mu.Unlock()
	}()
	for _, stale := range []string{"retire-old-namespace", "retire-old-instance", "retire-old-storage"} {
		t.Run(stale, func(t *testing.T) {
			f.owner.mu.Lock()
			f.owner.mode = stale
			f.owner.mu.Unlock()
			release, err := coordinator.ReleaseRetired(ctx, permit, f.auth, original)
			if !errors.Is(err, nativecontroller.ErrUnknown) || release.AbsenceDigest != "" {
				t.Fatal("released from stale physical observation", release, err)
			}
			if _, err := f.s.LookupRelease(ctx, intent.RequestKey); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("stale evidence recorded a release", err)
			}
			state, err := f.s.ReadBrokerGrantState(ctx)
			if err != nil || state.Allocated.Global.Runners != 1 || state.Released[intent.RequestKey] {
				t.Fatal("stale evidence changed the fixture's sole charge", err)
			}
		})
	}
}
