//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedinit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"golang.org/x/sys/unix"
)

// ObserveLocalGuestSettlement reads the root-owned terminal journal written by
// protectedinit.finishListener inside the original container's rootfs after
// all descendant processes were reaped and eth0 was observed down.
//
// This observation is strictly corroborative: local guest process exit and
// network closure never constitute an external GitHub intake-closure fence or
// authorize STOP/DELETE by themselves.
func ObserveLocalGuestSettlement(ctx context.Context, paths remotedisktelemetry.GuardedDirPaths, pre nativeidentity.DirPreStart) (string, error) {
	if ctx == nil || ctx.Err() != nil || !pre.Valid() || !pre.Allocation.Staged() ||
		!filepath.IsAbs(paths.SourceDirectory) || filepath.Clean(paths.SourceDirectory) != paths.SourceDirectory {
		return "", ErrIntakePending
	}
	rootRel := filepath.Join("containers", pre.NativeName, "rootfs")
	if !remotedisktelemetry.VerifyGuardedDirRoot(ctx, paths, rootRel, pre) {
		return "", ErrIntakeConflict
	}
	return readSettlementRecordFromRoot(paths.SourceDirectory, rootRel, pre.Allocation.DomainID, pre.ResourceID)
}

func readSettlementRecordFromRoot(sourceDir, rootRel, wantDomain, wantResourceID string) (string, error) {
	srcFD, err := unix.Openat2(unix.AT_FDCWD, sourceDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return "", ErrIntakePending
	}
	defer unix.Close(srcFD)

	relJournal := filepath.Join(rootRel, "var", "lib", "garm-capacity", wantResourceID, "state.json")
	fd, err := unix.Openat2(srcFD, relJournal, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return "", ErrIntakePending
	}
	f := os.NewFile(uintptr(fd), "protected-init-state")
	defer f.Close()

	var st unix.Stat_t
	const maxState = 16384
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o077 != 0 ||
		st.Nlink != 1 || st.Size <= 0 || st.Size > maxState {
		return "", ErrIntakePending
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || int64(len(raw)) != st.Size {
		return "", ErrIntakePending
	}
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	var rec protectedinit.Record
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if dec.Decode(&rec) != nil || dec.Decode(new(any)) != io.EOF {
		return "", ErrIntakeConflict
	}
	if rec.Domain != wantDomain || rec.Incarnation != wantResourceID ||
		rec.State != "process_tree_exited_unqualified" || !rec.GuestNetworkClosed ||
		rec.JobCompletionAuthorized || rec.At.IsZero() {
		return "", ErrIntakePending
	}
	sum := sha256.Sum256(append([]byte("garm-dir-local-settlement/v1\x00"), trimmed...))
	return hex.EncodeToString(sum[:]), nil
}
