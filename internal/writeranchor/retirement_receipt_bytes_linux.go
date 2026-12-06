//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

const retirementAcceptedMaxBytes = 4096

func retirementReceiptDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !localFS(path) {
		return nil, ErrUnavailable
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) ||
		st.Mode != unix.S_IFDIR|0700 || unix.Fstatfs(fd, &fs) != nil || fs.Type == unix.TMPFS_MAGIC {
		_ = unix.Close(fd)
		return nil, ErrUnavailable
	}
	return os.NewFile(uintptr(fd), path), nil
}

func canonicalRetirementAccepted(record nativeidentity.RetirementOperationRecord) ([]byte, RetirementAccepted, error) {
	if record.Step != "delete" || record.Outcome != "accepted" || !digest(record.ClaimID) ||
		!digest(record.IntentDigest) || !digest(record.RequestDigest) || !digest(record.PolicyDigest) ||
		record.PermitID == "" || record.DomainID == "" || record.NativeName == "" ||
		record.ResourceID == "" || record.Dataset == "" || record.DatasetGUID == "" ||
		record.OperationID == "" || len(record.OperationID) > 128 {
		return nil, RetirementAccepted{}, ErrConflict
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > retirementAcceptedMaxBytes {
		return nil, RetirementAccepted{}, ErrConflict
	}
	sum := sha256.Sum256(raw)
	return raw, RetirementAccepted{ClaimID: record.ClaimID, OperationID: record.OperationID, RecordSHA256: hex.EncodeToString(sum[:])}, nil
}

// StageRetirementAccepted durably stores the exact authenticated, postchecked
// owner bytes before journal commitment. Existing identical bytes are safe to
// reuse; staged bytes alone have no authority and must never be disclosed.
func StageRetirementAccepted(dir string, record nativeidentity.RetirementOperationRecord) (RetirementAccepted, error) {
	raw, accepted, err := canonicalRetirementAccepted(record)
	if err != nil {
		return RetirementAccepted{}, err
	}
	d, err := retirementReceiptDirectory(dir)
	if err != nil {
		return RetirementAccepted{}, err
	}
	defer d.Close()
	dfd := int(d.Fd())
	tmp := ".stage-" + rand.Text()
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return RetirementAccepted{}, ErrUnavailable
	}
	defer unix.Unlinkat(dfd, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	n, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil {
		return RetirementAccepted{}, ErrUncertain
	}
	if err := unix.Renameat2(dfd, tmp, dfd, accepted.RecordSHA256, unix.RENAME_NOREPLACE); err != nil {
		if err != unix.EEXIST || !bytes.Equal(readRetirementReceipt(dfd, accepted.RecordSHA256), raw) {
			return RetirementAccepted{}, ErrConflict
		}
	}
	if d.Sync() != nil {
		return RetirementAccepted{}, ErrUncertain
	}
	return accepted, nil
}

func readRetirementReceipt(dfd int, digestName string) []byte {
	if !digest(digestName) {
		return nil
	}
	fd, err := unix.Openat(dfd, digestName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), digestName)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) ||
		st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > retirementAcceptedMaxBytes {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, retirementAcceptedMaxBytes+1))
	if err != nil || len(raw) > retirementAcceptedMaxBytes || int64(len(raw)) != st.Size {
		return nil
	}
	return raw
}

// ReadCommittedRetirementAccepted returns only a historical receipt. It cannot
// resume observation of a lost native operation, authorize release, or replay
// DELETE. The caller must authenticate the enrolled owner before invoking it.
func (s *Store) ReadCommittedRetirementAccepted(ctx context.Context, dir string, heads RetirementHeadAuthority, enrollment RetirementEnrollment, spend RetirementSpend, spent Head, expected RetirementAccepted) (nativeidentity.RetirementOperationRecord, error) {
	var zero nativeidentity.RetirementOperationRecord
	if s == nil || heads == nil || !enrollment.valid() || s.binding != enrollment.Binding ||
		spend.Generation != enrollment.OwnerGeneration || !spent.valid() ||
		!digest(spend.Allocation) || !digest(spend.Incarnation) || !spend.ExpectedHead.valid() ||
		!digest(expected.ClaimID) || !digest(expected.RecordSHA256) || expected.OperationID == "" || len(expected.OperationID) > 128 {
		return zero, ErrConflict
	}
	pinned, err := heads.CurrentRetirementHead(ctx, enrollment.Binding, enrollment.OwnerGeneration)
	if err != nil || !pinned.valid() {
		return zero, ErrUnavailable
	}
	published, err := s.Published(ctx)
	if err != nil || published != pinned {
		return zero, ErrConflict
	}
	id := retirementHash("garm-retirement-allocation/v1", spend.Allocation)
	lineage := enrollment.Binding.Lineage
	spentDigest := retirementHash("garm-retirement-spend/v1", lineage, spend.ExpectedHead.CheckpointSHA256, id, spend.Incarnation, spend.Generation)
	r, err := s.Original(ctx, id)
	if err != nil || r == nil || r.State != "committed" || r.Advance.Previous != spend.ExpectedHead ||
		r.Advance.Next != spent || spent.CheckpointSHA256 != spentDigest {
		return zero, ErrConflict
	}
	a, err := s.Original(ctx, retirementHash("garm-retirement-accepted-allocation/v1", spend.Allocation))
	if err != nil || a == nil || a.State != "committed" || a.Advance.Previous.Epoch < spent.Epoch || a.Advance.Next.Epoch > pinned.Epoch ||
		a.Advance.Next.CheckpointSHA256 != retirementHash("garm-retirement-accepted/v1", lineage,
			a.Advance.Previous.CheckpointSHA256, spent.CheckpointSHA256, id, expected.ClaimID, expected.OperationID, expected.RecordSHA256) {
		return zero, ErrConflict
	}
	d, err := retirementReceiptDirectory(dir)
	if err != nil {
		return zero, err
	}
	defer d.Close()
	raw := readRetirementReceipt(int(d.Fd()), expected.RecordSHA256)
	var record nativeidentity.RetirementOperationRecord
	if json.Unmarshal(raw, &record) != nil {
		return zero, ErrUnavailable
	}
	canonical, actual, err := canonicalRetirementAccepted(record)
	if err != nil || actual != expected || !bytes.Equal(raw, canonical) {
		return zero, ErrConflict
	}
	published, err = s.Published(ctx)
	if err != nil || published != pinned {
		return zero, ErrConflict
	}
	current, err := heads.CurrentRetirementHead(ctx, enrollment.Binding, enrollment.OwnerGeneration)
	if err != nil || current != pinned || ctx.Err() != nil {
		return zero, ErrConflict
	}
	return record, nil
}
