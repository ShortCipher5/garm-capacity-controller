//go:build linux

package writeranchor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
)

const (
	RetirementRoleNative  = "native"
	RetirementRoleStorage = "storage"
)

type GenerationRelease struct {
	NativeDeleteAttempt string `json:"native_delete_attempt_sha256"`
	Epoch               uint64 `json:"epoch"`
	Allocation          string `json:"allocation_sha256"`
	RequestKey          string `json:"request_key"`
	ReleaseKey          string `json:"release_key"`
	Sequence            int64  `json:"release_sequence"`
	StorageCheckpoint   Head   `json:"storage_checkpoint"`
}
type GenerationTerminal struct {
	Release   GenerationRelease `json:"release"`
	Signature string            `json:"signature"`
}

// GuardedDirWriteCommitment is the original attempt identity retained by the native keeper.
func GuardedDirWriteCommitment(original, claim, dispatch string) string {
	return retirementHash("native-dir-write-attempt/v1", original, claim, dispatch)
}
func (r GenerationRelease) valid() bool {
	return digest(r.NativeDeleteAttempt) && r.Epoch > 0 && r.Sequence > 0 && digest(r.Allocation) && digest(r.RequestKey) && digest(r.ReleaseKey) && r.StorageCheckpoint.valid()
}
func (r GenerationRelease) message() []byte {
	b, _ := json.Marshal(r)
	return append([]byte("garm/keeper/verified-original-release/v1\x00"), b...)
}
func SignGenerationTerminal(r GenerationRelease, key ed25519.PrivateKey) (GenerationTerminal, error) {
	if !r.valid() || len(key) != ed25519.PrivateKeySize {
		return GenerationTerminal{}, ErrConflict
	}
	return GenerationTerminal{r, hex.EncodeToString(ed25519.Sign(key, r.message()))}, nil
}
func (t GenerationTerminal) Verify(epoch uint64, a nativeidentity.DirAllocation, key ed25519.PublicKey) bool {
	return a.Valid() && a.Staged() && t.VerifyIdentity(epoch, a.RequestKey, a.Digest(), key)
}
func (t GenerationTerminal) VerifyIdentity(epoch uint64, request, allocation string, key ed25519.PublicKey) bool {
	sig, err := hex.DecodeString(t.Signature)
	return t.Release.valid() && t.Release.Epoch == epoch && t.Release.Allocation == allocation && t.Release.RequestKey == request && len(key) == ed25519.PublicKeySize && err == nil && hex.EncodeToString(sig) == t.Signature && ed25519.Verify(key, t.Release.message(), sig)
}
func GenerationRetirementHead(base Binding, role string, prev, a nativeidentity.DirAllocation, epoch uint64) (Head, error) {
	if !base.valid() || (role != RetirementRoleNative && role != RetirementRoleStorage) || epoch < 2 || !prev.Staged() || !prev.Valid() || !a.Valid() || !a.Staged() ||
		prev.Controller != a.Controller || prev.RepositoryID != a.RepositoryID || prev.GARMPoolID != a.GARMPoolID || prev.GroupID != a.GroupID || prev.Host != a.Host || prev.RequestKey == a.RequestKey || prev.OwnerIncarnation == a.OwnerIncarnation || prev.DomainID == a.DomainID {
		return Head{}, ErrConflict
	}
	return Head{Epoch: 1, CheckpointSHA256: retirementHash("garm/keeper/generation-genesis/v1", base.Authority, base.Scope, base.Lineage, role, strconv.FormatUint(epoch, 10), prev.Digest(), a.Digest())}, nil
}
func terminalName(epoch uint64) string { return fmt.Sprintf("terminal-%d.json", epoch) }
func ReadGenerationTerminal(dir string, epoch uint64, a nativeidentity.DirAllocation, key ed25519.PublicKey) (GenerationTerminal, error) {
	var out GenerationTerminal
	path := filepath.Join(dir, terminalName(epoch))
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return out, err
	}
	b, err := securefiles.ReadRootPublicRecord(path)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(b, &out) != nil || !out.Verify(epoch, a, key) {
		return GenerationTerminal{}, ErrConflict
	}
	canonical, _ := json.Marshal(out)
	if !bytes.Equal(b, canonical) {
		return GenerationTerminal{}, ErrConflict
	}
	return out, nil
}
func readGenerationFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 8192 {
		return nil, ErrConflict
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, ErrConflict
	}
	buf := make([]byte, info.Size())
	n, err := f.ReadAt(buf, 0)
	if err != nil || n != len(buf) {
		return nil, ErrConflict
	}
	return buf, nil
}
func PublishGenerationTerminal(dir string, t GenerationTerminal) error {
	if !t.Release.valid() {
		return ErrConflict
	}
	raw, _ := json.Marshal(t)
	return securefiles.PublishRootPublicGeneration(filepath.Join(dir, terminalName(t.Release.Epoch)), raw)
}

// Link is the commit point. A partial temporary file cannot replace a previously published receipt.
func publishGenerationRecord(dir, name string, raw []byte) error {
	if _, ok := private(dir, true); !ok || !localFS(dir) || filepath.Base(name) != name {
		return ErrUnavailable
	}
	f, err := os.CreateTemp(dir, ".generation-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ErrUncertain
	}
	path := filepath.Join(dir, name)
	if err = os.Link(f.Name(), path); err != nil {
		b, readErr := readGenerationFile(path)
		if !os.IsExist(err) || readErr != nil || !bytes.Equal(raw, b) {
			return ErrConflict
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
