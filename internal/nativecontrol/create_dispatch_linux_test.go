//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusownerjournal"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestGuardedCreateJournalRejectsUnknownAndDuplicateAcrossReopen(t *testing.T) {
	for _, mode := range []string{"lost-native-ack", "lost-before-dispatch", "closed-journal", "stopped", "wrong-digest", "central-ack-lost"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			h := func(ch string) string { return strings.Repeat(ch, 64) }
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			checkpoint, err := openNativeCreateCheckpoint(dir, h("1"), h("2"), h("3"))
			if err != nil {
				t.Fatal(err)
			}
			defer checkpoint.close()
			path, scope := filepath.Join(dir, "dispatch.db"), h("9")
			j, err := incusownerjournal.Initialize(ctx, path, scope)
			if err != nil {
				t.Fatal(err)
			}
			lineage := j.Lineage()
			defer j.Close()
			guard := &nativeCreateDispatch{journal: j, checkpoint: checkpoint, scope: scope}
			claim := admission.NativeOperationClaim{ID: h("4"), PermitID: "permit", EnvelopeDigest: h("5"),
				ParentClaimID: h("6"), RequestDigest: h("7"), Step: admission.NativeCreateStopped}
			r := nativeidentity.OperationRecord{StepClaimID: claim.ID, PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest,
				ParentClaimID: claim.ParentClaimID, Step: claim.Step, DomainID: h("1"), PolicyDigest: h("2"), NativeName: "runner-1",
				Outcome: "unknown"}
			step := &ownerStep{claim: claim, accepted: r}
			var calls atomic.Int32
			create := func(context.Context) (nativeapi.Operation, error) {
				calls.Add(1)
				state, err := guard.journal.State(ctx)
				if err != nil || state.DispatchUnresolved != 1 {
					t.Fatalf("backend entered before durable dispatch claim: %+v %v", state, err)
				}
				return nativeapi.Operation{}, errors.New("initial response lost")
			}
			commit := func(context.Context) error {
				if mode == "central-ack-lost" {
					return errors.New("central reply lost")
				}
				return nil
			}
			body := claim.RequestDigest
			switch mode {
			case "lost-before-dispatch":
				if err := j.Accept(ctx, incusownerjournal.Intent{Epoch: 1, Request: claim.ID, PayloadDigest: body}); err != nil {
					t.Fatal(err)
				}
				if err := j.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := incusownerjournal.Open(ctx, path, scope, lineage)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				guard.journal = reopened
			case "closed-journal":
				if err := j.Close(); err != nil {
					t.Fatal(err)
				}
			case "stopped":
				if err := j.StopNew(ctx); err != nil {
					t.Fatal(err)
				}
			case "wrong-digest":
				body = h("8")
			}
			if _, err := guard.run(ctx, step, body, commit, create); !errors.Is(err, ErrControl) {
				t.Fatal("unknown or invalid outcome reported success")
			}
			want := int32(0)
			if mode == "lost-native-ack" {
				want = 1
			}
			if calls.Load() != want {
				t.Fatalf("backend calls=%d, expected %d", calls.Load(), want)
			}
			if _, err := os.Stat(filepath.Join(dir, claim.ID+".json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unacknowledged backend result was checkpointed")
			}
			if mode == "lost-native-ack" {
				if err := j.Close(); err != nil {
					t.Fatal(err)
				}
				next, err := incusownerjournal.Open(ctx, path, scope, lineage)
				if err != nil {
					t.Fatal(err)
				}
				defer next.Close()
				guard.journal = next
				for _, pair := range [][2]string{{h("4"), h("7")}, {h("4"), h("8")}, {h("8"), h("8")}} {
					duplicate := *step
					duplicate.claim.ID, duplicate.claim.RequestDigest = pair[0], pair[1]
					duplicate.accepted.StepClaimID = pair[0]
					if _, err := guard.run(ctx, &duplicate, pair[1], commit, create); !errors.Is(err, ErrControl) {
						t.Fatal("reopened guard accepted duplicate, conflict, or other claim behind unknown")
					}
				}
				if calls.Load() != 1 {
					t.Fatal("reopened owner called native again")
				}
			}
		})
	}
}

func TestGuardedNativeCreateRouteIsStrictlyOneMutation(t *testing.T) {
	for _, route := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, ExecutionPath, true},
		{http.MethodPost, ExecutionPath + "?token=unused", false},
		{http.MethodPost, ExecutionPath + "/permit/start", false},
		{http.MethodPost, ExecutionPath + "/permit/bootstrap", false},
		{http.MethodPost, ExecutionPath + "/permit/retire-stop", false},
		{http.MethodPost, ExecutionPath + "/permit/retire-delete", false},
		{http.MethodDelete, "/1.0/instances/runner", false},
		{http.MethodGet, "/v1/native/operations/claim", true},
	} {
		if got := permitsGuardedCreateRoute(httptest.NewRequest(route.method, route.path, nil)); got != route.want {
			t.Errorf("%s %s allowed=%v, expected %v", route.method, route.path, got, route.want)
		}
	}
}
