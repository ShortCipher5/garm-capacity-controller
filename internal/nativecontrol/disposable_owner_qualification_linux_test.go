//go:build linux

package nativecontrol

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
)

// runDisposableOwnerQualification is test-only orchestration, not a test
// fixture or production entry. The supplied owner and registration must have
// actually performed the original protected enrollment/START. The waiting
// hook may only observe and corroborate genuine job/root-fence evidence and
// create the canonical retirement intent; it has no lifecycle handle.
func runDisposableOwnerQualification(ctx context.Context, owner *executionOwner, store *admission.SQLiteStore, ownerTLS *tls.ConnectionState, permit string, registration admission.NativeCounterRegistration, committer nativecontroller.DisposableStopCommitter, awaitIntent func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil || !committer.BoundTo(store) || owner == nil || !permitID(permit) || awaitIntent == nil {
		return errObservedLifecycle
	}
	// Bound only the qualification session. The launch bridge independently
	// has its tighter four-second window before any GitHub discovery.
	stage, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	lifecycle, err := owner.openOriginalObservedPreview(stage, store, ownerTLS, permit, registration, stagedObservedPreviewSink(store, ownerTLS, permit))
	if err != nil {
		return err
	}
	defer lifecycle.close()
	if err := awaitIntent(stage); err != nil || stage.Err() != nil {
		return errObservedLifecycle
	}
	intent, _, err := store.LookupNativeRetirement(stage, permit)
	if err != nil || intent.PermitID != permit {
		return errObservedLifecycle
	}
	return stageStoppedObservedPreview(stage, lifecycle, intent, func(ctx context.Context, p, claim string) error {
		return committer.Commit(ctx, store, p, claim)
	})
}

func TestDisposableOwnerQualificationRejectsDetachedCommitter(t *testing.T) {
	permit := strings.Repeat("a", 32)
	x := &ownerExecution{}
	owner := &executionOwner{permits: map[string]*ownerExecution{permit: x}}
	err := runDisposableOwnerQualification(context.Background(), owner, nil, nil, permit, admission.NativeCounterRegistration{}, nativecontroller.DisposableStopCommitter{}, func(context.Context) error {
		t.Fatal("detached committer attempted intent discovery")
		return nil
	})
	if err == nil || x.retainedCounters != nil || x.retirement != nil {
		t.Fatal("detached committer entered original owner")
	}
}
