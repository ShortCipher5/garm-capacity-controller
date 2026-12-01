//go:build linux

package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestGuardedCreateCentralGenerationBurnAndStaleOwner(t *testing.T) {
	for _, mode := range []string{"burn-once", "old-reconciliation-epoch"} {
		t.Run(mode, func(t *testing.T) {
			f := nativeExecutionFixture(t)
			ctx := context.Background()
			binding := f.observation.Record()
			scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{"native-owner-create-dispatch/v1",
				binding.DomainID, binding.NativeServerKey, binding.NativeOrigin, binding.NativeScope,
				binding.PolicyDigest, binding.OwnerServerLeaf}, "\x00")))
			measure := func() historyattestation.Head {
				t.Helper()
				var head historyattestation.Head
				err := f.store.readTransaction(ctx, func(tx *sql.Tx) error {
					var e error
					head, e = measureGuardedHistory(ctx, tx, historyattestation.Pins{})
					return e
				})
				if err != nil {
					t.Fatal(err)
				}
				return head
			}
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
				before := measure()
				grant, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in)
				if err != nil || grant.Request != in || grant.EnrolledGeneration != envelope.DomainBindingSequence ||
					grant.ReconciliationEpoch != envelope.ReconciliationEpoch {
					t.Fatalf("exact original owner did not get first grant: %v", err)
				}
				after := measure()
				if after.Generation != before.Generation+2 || after.Digest == before.Digest {
					t.Fatal("exact guarded grant audit records did not advance the history cursor")
				}
				if _, err := f.store.CommitGuardedCreateDispatch(ctx, f.owner, in); err == nil {
					t.Fatal("identical grant replayed")
				}
			})
			if mode != "burn-once" {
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
				if _, err := reopened.CommitGuardedCreateDispatch(ctx, f.owner, in); err == nil {
					t.Fatal("different claim revived burned enrolled generation")
				}
			})
		})
	}
}
