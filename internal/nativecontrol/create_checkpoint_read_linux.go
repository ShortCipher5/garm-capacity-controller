//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type checkpointDiagnostic string

const (
	checkpointUnresolved checkpointDiagnostic = "unresolved"
	checkpointCorrelated checkpointDiagnostic = "correlated-not-authority"
)

// diagnoseNativeCreateCheckpoint never opens an Incus socket or contacts an
// endpoint. The caller must provide sealed evidence collected independently
// from the still-original enrolled owner. Matching evidence is informative
// only: this code cannot detect owner/ledger restoration with copied private
// keys, or establish an independent rollback anchor or safe adoption.
func (c *nativeCreateCheckpoint) diagnoseNativeCreateCheckpoint(ctx context.Context, store *admission.SQLiteStore, claimID string, original nativeidentity.Observation, accepted nativeidentity.OperationObservation) checkpointDiagnostic {
	if ctx == nil || ctx.Err() != nil || c == nil || store == nil || !original.Valid() || !accepted.Valid() {
		return checkpointUnresolved
	}
	r, err := c.readNativeCreateCheckpoint(claimID)
	if err != nil || store.CheckNativeCreateCheckpoint(ctx, claimID, r.RequestDigest, r.OwnerLeaf, r.Record, original, accepted) != nil {
		return checkpointUnresolved
	}
	return checkpointCorrelated
}

// readNativeCreateCheckpoint validates byte-canonical local storage, not
// authenticity. It deliberately has no connection to nativeapi.Operation.
func (c *nativeCreateCheckpoint) readNativeCreateCheckpoint(claimID string) (nativeCreateReceipt, error) {
	if c == nil || c.root == nil || !hash(claimID) {
		return nativeCreateReceipt{}, ErrControl
	}
	dir, err := c.root.Stat(".")
	if err != nil || !privateCheckpointDirectory(dir) {
		return nativeCreateReceipt{}, ErrControl
	}
	f, err := c.root.OpenFile(claimID+".json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nativeCreateReceipt{}, ErrControl
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() <= 0 || fi.Size() > 4096 {
		return nativeCreateReceipt{}, ErrControl
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return nativeCreateReceipt{}, ErrControl
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) != int(fi.Size()) {
		return nativeCreateReceipt{}, ErrControl
	}
	var r nativeCreateReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return nativeCreateReceipt{}, ErrControl
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) || r.Schema != "native-create-acceptance/v1" || r.OwnerLeaf != c.owner ||
		!hash(r.RequestDigest) || !r.Record.Valid() || r.Record.Step != admission.NativeCreateStopped || r.Record.Outcome != "accepted" ||
		r.Record.ResourceID != "" || r.Record.StepClaimID != claimID || r.Record.DomainID != c.domain || r.Record.PolicyDigest != c.policy {
		return nativeCreateReceipt{}, ErrControl
	}
	return r, nil
}
