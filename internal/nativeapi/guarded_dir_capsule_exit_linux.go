//go:build linux

package nativeapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const capsuleExitVersion = "garm-dir-capsule-pidfd-exit/v1"

type capsuleExitStatement struct {
	Version       string            `json:"version"`
	Allocation    string            `json:"allocation_sha256"`
	ProcessRecord string            `json:"process_record_sha256"`
	KeeperHead    writeranchor.Head `json:"keeper_head"`
}

// RetainedCapsuleExit is the exact host owner's journaled positive pidfd
// readback. Recovery carries no daemon connection or native write capability.
type RetainedCapsuleExit struct {
	statement capsuleExitStatement
}

type capsuleExitEnvelope struct {
	Statement capsuleExitStatement `json:"statement"`
	Signature string               `json:"signature"`
}

func validExitHead(h writeranchor.Head) bool {
	return h.Epoch > 0 && hash(h.CheckpointSHA256)
}

func retainCapsuleExit(directory *os.File, terminal DirProcessTerminal, head writeranchor.Head, signer ed25519.PrivateKey) error {
	a := terminal.original.PreStart.Allocation
	if !terminal.original.Valid() || !hash(terminal.claim) || !uuid(terminal.operation) || terminal.at.IsZero() {
		return ErrNative
	}
	s := capsuleExitStatement{capsuleExitVersion, a.Digest(), terminal.retained().TerminalRecord(), head}
	sig, err := signDirOwnerRecord(signer, capsuleExitVersion, s)
	if err != nil {
		return ErrNative
	}
	raw, err := json.Marshal(capsuleExitEnvelope{s, sig})
	if err != nil {
		return ErrNative
	}
	if writeCapsuleRecord(directory, "shutdown-exited", raw) == nil {
		return nil
	}
	retained, err := readCapsuleExit(directory, a, signer.Public().(ed25519.PublicKey), uint32(os.Geteuid()))
	if err != nil || retained.statement != s || directory.Sync() != nil {
		return ErrNative
	}
	return nil
}

// ReadRetainedCapsuleExit returns fs.ErrNotExist only for a fresh journal
// path. An existing journal with incomplete or absent exit proof stays held.
func ReadRetainedCapsuleExit(path string, a nativeidentity.DirAllocation, key ed25519.PublicKey) (RetainedCapsuleExit, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return RetainedCapsuleExit{}, ErrNative
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOENT) {
		return RetainedCapsuleExit{}, os.ErrNotExist
	}
	if err != nil {
		return RetainedCapsuleExit{}, ErrNative
	}
	directory := os.NewFile(uintptr(fd), path)
	defer directory.Close()
	return readCapsuleExit(directory, a, key, 0)
}

func readCapsuleExit(directory *os.File, a nativeidentity.DirAllocation, key ed25519.PublicKey, uid uint32) (RetainedCapsuleExit, error) {
	var out RetainedCapsuleExit
	var st unix.Stat_t
	if !a.Valid() || a.StorageLayout != nativeidentity.DirCapsuleLayout || len(key) != ed25519.PublicKeySize ||
		unix.Fstat(int(directory.Fd()), &st) != nil || st.Uid != uid || st.Mode != unix.S_IFDIR|0700 {
		return out, ErrNative
	}
	retained, err := readCapsuleRecord(directory, "shutdown-exited", uid)
	if err != nil {
		return out, ErrNative
	}
	intent, err := readCapsuleRecord(directory, "shutdown", uid)
	if err != nil {
		return out, ErrNative
	}
	var e capsuleExitEnvelope
	if json.Unmarshal(retained, &e) != nil || e.Statement.Version != capsuleExitVersion || e.Statement.Allocation != a.Digest() ||
		!hash(e.Statement.ProcessRecord) || string(intent) != e.Statement.ProcessRecord+"\n" || !validExitHead(e.Statement.KeeperHead) {
		return out, ErrNative
	}
	canonical, err := json.Marshal(e)
	statement, statementErr := json.Marshal(e.Statement)
	sig, sigErr := hex.DecodeString(e.Signature)
	if err != nil || !bytes.Equal(retained, canonical) || statementErr != nil || sigErr != nil ||
		hex.EncodeToString(sig) != e.Signature || !ed25519.Verify(key, append([]byte(capsuleExitVersion+"\x00"), statement...), sig) {
		return out, ErrNative
	}
	return RetainedCapsuleExit{statement: e.Statement}, nil
}

func readCapsuleRecord(directory *os.File, name string, uid uint32) ([]byte, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrNative
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uid || st.Nlink != 1 || st.Mode != unix.S_IFREG|0600 || st.Size <= 0 || st.Size > 2048 {
		return nil, ErrNative
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil || int64(len(raw)) != st.Size || f.Sync() != nil {
		return nil, ErrNative
	}
	return raw, nil
}

func (p RetainedCapsuleExit) ProcessRecord() string { return p.statement.ProcessRecord }

func (p RetainedCapsuleExit) KeeperHead() writeranchor.Head { return p.statement.KeeperHead }

// ReconnectRetainedCapsuleTerminal requires the writer's independently
// retained original DELETE to match the local shutdown intent and exit fact.
func (p RetainedCapsuleExit) ReconnectRetainedCapsuleTerminal(ctx context.Context, original nativeidentity.DirIncarnation,
	claim, operation, terminalRecord string, raw []byte, key ed25519.PublicKey) (DirProcessTerminal, error) {
	if ctx == nil || ctx.Err() != nil || !original.Valid() || p.statement.Allocation != original.PreStart.Allocation.Digest() ||
		p.statement.ProcessRecord != terminalRecord {
		return DirProcessTerminal{}, ErrNative
	}
	s, err := nativeidentity.VerifyDirRetainedProcess(raw, key, original, claim, operation, time.Now())
	if err != nil || s.TerminalRecord() != terminalRecord {
		return DirProcessTerminal{}, ErrNative
	}
	return DirProcessTerminal{original, claim, operation, s.CompletedAt}, nil
}
