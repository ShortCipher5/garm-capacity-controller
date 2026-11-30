//go:build linux

package admission

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestGuardedCreateCentralGenerationBurnAndStaleOwner(t *testing.T) {
	for _, mode := range []string{"burn-once", "old-reconciliation-epoch", "reviewed-stop-resume"} {
		t.Run(mode, func(t *testing.T) {
			f := nativeExecutionFixture(t)
			ctx := context.Background()
			binding := f.observation.Record()
			scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{"native-owner-create-dispatch/v1",
				binding.DomainID, binding.NativeServerKey, binding.NativeOrigin, binding.NativeScope,
				binding.PolicyDigest, binding.OwnerServerLeaf}, "\x00")))
			var first GuardedCreateDispatchRequest
			issue := func(name string, check func(GuardedCreateDispatchRequest, NativeExecutionEnvelope)) {
				p, h := stockPlan(t, f.store, name)
				_, err := f.store.ExecuteStockProviderDispatch(ctx, p, h, stockAuthority(), stockDigest(), func(ctx context.Context, permit DispatchPermit) (DispatchReceipt, error) {
					envelope, digest := nativeEnvelope(t, f, permit)
					parent, err := f.store.ConsumeNativeExecution(ctx, f.owner, permit.ID(), digest)
					if err != nil {
						t.Fatal(err)
					}
					step, err := f.store.ClaimNativeCreate(ctx, f.owner, permit.ID(), digest, parent.ClaimID)
					if err != nil {
						t.Fatal(err)
					}
					check(GuardedCreateDispatchRequest{ClaimID: step.ID, PermitID: step.PermitID, RequestDigest: step.RequestDigest, OwnerScope: scope}, envelope)
					return DispatchReceipt{}, errors.New("lost owner acknowledgement")
				})
				if !errors.Is(err, ErrDispatchUnknown) {
					t.Fatal(err)
				}
			}
			issue("central-generation-first", func(in GuardedCreateDispatchRequest, envelope NativeExecutionEnvelope) {
				first = in
				unbound := in
				unbound.OwnerScope = strings.Repeat("f", 64)
				if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, unbound); err == nil {
					t.Fatal("foreign daemon scope granted")
				}
				if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.controller, in); err == nil {
					t.Fatal("non-owner TLS role granted")
				}
				if mode == "old-reconciliation-epoch" {
					if _, err := f.store.BeginReconciliation(ctx); err != nil {
						t.Fatal(err)
					}
					if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in); err == nil {
						t.Fatal("stale predecessor got final grant after controller fence")
					}
					return
				}
				if mode == "reviewed-stop-resume" {
					initial, err := f.store.GuardedCreateStopStatus(ctx, f.binding.Sequence)
					if err != nil || initial.Stopped || initial.GrantBurned {
						t.Fatal(initial, err)
					}
					stopped, err := f.store.ChangeGuardedCreateStop(ctx, initial, true)
					if err != nil || !stopped.Stopped || stopped.GrantBurned {
						t.Fatal(stopped, err)
					}
					observer, err := OpenSQLite(f.store.path, Config{})
					if err != nil {
						t.Fatal(err)
					}
					defer observer.Close()
					seen, err := observer.GuardedCreateStopStatus(ctx, f.binding.Sequence)
					if err != nil || seen != stopped {
						t.Fatal("cold read lost original stop acknowledgement", seen, err)
					}
					if _, err := observer.CommitGuardedCreateDispatch(ctx, f.owner, in); !errors.Is(err, ErrGuardedCreateStopped) {
						t.Fatal("stopped owner granted or unknown rejection", err)
					}
					if _, err := observer.ChangeGuardedCreateStop(ctx, initial, false); err == nil {
						t.Fatal("stale operator review admitted resume")
					}
					resumed, err := observer.ChangeGuardedCreateStop(ctx, seen, false)
					if err != nil || resumed.Stopped || resumed.Revision <= stopped.Revision {
						t.Fatal(resumed, err)
					}
					if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in); !errors.Is(err, ErrGuardedCreateStopped) {
						t.Fatal("pre-stop envelope revived on resume", err)
					}
					return
				}
				grant, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in)
				if err != nil || grant.Request != in || grant.EnrolledGeneration != envelope.DomainBindingSequence ||
					grant.ReconciliationEpoch != envelope.ReconciliationEpoch {
					t.Fatalf("exact original owner did not get first grant: %v", err)
				}
				if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in); err == nil {
					t.Fatal("identical grant replayed")
				}
			})
			if mode == "old-reconciliation-epoch" {
				return
			}
			reopened, err := OpenSQLite(f.store.path, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			f.store = reopened
			issue("central-generation-distinct", func(in GuardedCreateDispatchRequest, _ NativeExecutionEnvelope) {
				if in == first {
					t.Fatal("fixture did not issue distinct canonical request")
				}
				if mode == "reviewed-stop-resume" {
					if _, err := reopened.CommitGuardedCreateDispatch(ctx, f.owner, in); err != nil {
						t.Fatal("newly reviewed envelope did not get first grant:", err)
					}
				}
				if _, err := reopened.CommitGuardedCreateDispatch(ctx, f.owner, in); err == nil {
					t.Fatal("different claim revived burned enrolled generation")
				}
				state, err := reopened.GuardedCreateStopStatus(ctx, f.binding.Sequence)
				if err != nil || !state.GrantBurned {
					t.Fatal("lost grant marker after missing owner receipt", state, err)
				}
				stop, err := reopened.ChangeGuardedCreateStop(ctx, state, true)
				if err != nil || !stop.GrantBurned || !stop.Stopped {
					t.Fatal("stop incorrectly settled the accepted grant", stop, err)
				}
				if _, err := reopened.ChangeGuardedCreateStop(ctx, stop, false); err == nil {
					t.Fatal("ambiguous grant did not prevent resume")
				}
			})
		})
	}
}
