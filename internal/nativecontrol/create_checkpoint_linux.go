//go:build linux

package nativecontrol

import (
	"encoding/json"
	"os"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// nativeCreateCheckpoint is a dormant owner-side log of original CREATE
// acknowledgements. It is not a fence, independent rollback anchor, restart
// adoption API, or authorization to repeat a mutation.
type nativeCreateCheckpoint struct {
	root                  *os.Root
	domain, policy, owner string
}

type nativeCreateReceipt struct {
	Schema        string                         `json:"schema"`
	OwnerLeaf     string                         `json:"owner_leaf"`
	RequestDigest string                         `json:"request_digest"`
	Record        nativeidentity.OperationRecord `json:"record"`
}

func openNativeCreateCheckpoint(path, domain, policy, owner string) (*nativeCreateCheckpoint, error) {
	if path == "" || !hash(domain) || !hash(policy) || !hash(owner) {
		return nil, ErrControl
	}
	info, err := os.Lstat(path)
	if err != nil || !privateCheckpointDirectory(info) {
		return nil, ErrControl
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrControl
	}
	opened, err := root.Stat(".")
	if err != nil || !privateCheckpointDirectory(opened) || !os.SameFile(info, opened) {
		root.Close()
		return nil, ErrControl
	}
	return &nativeCreateCheckpoint{root: root, domain: domain, policy: policy, owner: owner}, nil
}

func privateCheckpointDirectory(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && info.Mode().Perm() == 0700 && stat.Uid == uint32(os.Geteuid())
}

func (c *nativeCreateCheckpoint) close() error { return c.root.Close() }

// capture is called only immediately after the original private-domain
// CreateStopped call. A missing/lost acknowledgement cannot be replaced by a
// supplied UUID, project/name lookup, or an operator record.
func (c *nativeCreateCheckpoint) capture(step *ownerStep, op nativeapi.Operation) error {
	if c == nil || step == nil || !op.Valid() || op.Outcome() != "accepted" || op.DomainID() != c.domain ||
		op.PolicyDigest() != c.policy || op.Name() != step.accepted.NativeName {
		return ErrControl
	}
	record := step.accepted
	if record.Outcome != "unknown" || record.OperationID != "" {
		return ErrControl
	}
	record.Outcome = "accepted"
	record.OperationID = op.ID()
	return c.persist(step.claim, record)
}

func (c *nativeCreateCheckpoint) persist(claim admission.NativeOperationClaim, record nativeidentity.OperationRecord) error {
	if c == nil || c.root == nil || !hash(claim.RequestDigest) || !record.Valid() ||
		claim.Step != admission.NativeCreateStopped || record.Step != claim.Step || record.Outcome != "accepted" ||
		record.ResourceID != "" || record.DomainID != c.domain || record.PolicyDigest != c.policy ||
		record.PermitID != claim.PermitID || record.EnvelopeDigest != claim.EnvelopeDigest ||
		record.ParentClaimID != claim.ParentClaimID || record.StepClaimID != claim.ID {
		return ErrControl
	}
	info, err := c.root.Stat(".")
	if err != nil || !privateCheckpointDirectory(info) {
		return ErrControl
	}
	raw, err := json.Marshal(nativeCreateReceipt{
		Schema: "native-create-acceptance/v1", OwnerLeaf: c.owner, RequestDigest: claim.RequestDigest, Record: record,
	})
	if err != nil {
		return ErrControl
	}
	// Exclusive creation makes a claim single-use even after reopen. A crash
	// during storage may leave an incomplete file; no reader/restorer is
	// provided and neither a partial file nor a duplicate permits redispatch.
	f, err := c.root.OpenFile(claim.ID+".json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrControl
	}
	n, writeErr := f.Write(raw)
	syncErr, closeErr := f.Sync(), f.Close()
	if n != len(raw) || writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrControl
	}
	dir, err := c.root.Open(".")
	if err != nil {
		return ErrControl
	}
	syncErr, closeErr = dir.Sync(), dir.Close()
	if syncErr != nil || closeErr != nil {
		return ErrControl
	}
	return nil
}
