//go:build linux

// Package dirfence implements an independent, rollback-resistant generation
// and dispatch fence outside the writer SQLite restore domain. It is backed
// by writeranchor.Store (and an optional separate-device monotonic head store)
// so restoring an older writer snapshot cannot roll back the current
// generation or reopen constructive dispatch for a superseded owner.
package dirfence

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

var (
	ErrUnavailable    = errors.New("independent dir generation fence unavailable; hold placement")
	ErrSuperseded     = errors.New("dir allocation generation superseded or rolled back; hold placement")
	ErrDispatchActive = errors.New("constructive dir dispatch active; promotion blocked")
	ErrConflict       = errors.New("dir generation fence conflict; preserve state")
)

const (
	defaultHoldTTL = 4 * time.Second
	maxHoldTTL     = 6 * time.Second
	maxRecordBytes = 16384
)

// ScopeKey uniquely identifies one logical guarded-dir lane (controller,
// repository, group, GARM pool, host).
func ScopeKey(a nativeidentity.DirAllocation) string {
	raw, _ := json.Marshal([5]string{a.Controller, a.RepositoryID, a.GroupID, a.GARMPoolID, a.Host})
	sum := sha256.Sum256(append([]byte("garm-dir-fence-scope/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// CheckpointDigest computes the deterministic monotonic checkpoint digest for
// a generation epoch inside the independent fence anchor.
func CheckpointDigest(scopeKey string, epoch uint64, allocationSHA, previousAllocationSHA string) string {
	raw, _ := json.Marshal([]any{scopeKey, epoch, allocationSHA, previousAllocationSHA})
	sum := sha256.Sum256(append([]byte("garm-dir-fence-checkpoint/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// GenerationRecord is the immutable on-disk record paired with each epoch in
// the independent writeranchor.Store.
type GenerationRecord struct {
	ScopeKey              string                       `json:"scope_key"`
	Epoch                 uint64                       `json:"epoch"`
	AllocationSHA256      string                       `json:"allocation_sha256"`
	PreviousAllocationSHA string                       `json:"previous_allocation_sha256,omitempty"`
	Allocation            nativeidentity.DirAllocation `json:"allocation"`
	Head                  writeranchor.Head            `json:"head"`
}

func (r GenerationRecord) Valid() bool {
	if !r.Allocation.Valid() || !r.Allocation.Staged() || r.Epoch == 0 ||
		r.ScopeKey != ScopeKey(r.Allocation) ||
		r.AllocationSHA256 != r.Allocation.Digest() ||
		r.Head.Epoch != r.Epoch {
		return false
	}
	if r.Epoch == 1 && r.PreviousAllocationSHA != "" {
		return false
	}
	if r.Epoch > 1 && !validHex32(r.PreviousAllocationSHA) {
		return false
	}
	return r.Head.CheckpointSHA256 == CheckpointDigest(r.ScopeKey, r.Epoch, r.AllocationSHA256, r.PreviousAllocationSHA)
}

func validHex32(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func randomID() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrUnavailable
	}
	return hex.EncodeToString(raw[:]), nil
}

// ProvisionConfig initializes a brand-new independent generation fence store.
type ProvisionConfig struct {
	JournalPath   string
	HeadStorePath string // optional; when set, must reside on a different device than JournalPath
	StateDir      string // private 0700 directory for immutable gen-<epoch>.json records
	Binding       writeranchor.Binding
	HeadBinding   writeranchor.Binding // required when HeadStorePath != ""
	Initial       nativeidentity.DirAllocation
}

// Provision explicitly initializes the independent generation fence for epoch 1.
// It fails if any store or generation record already exists.
func Provision(ctx context.Context, cfg ProvisionConfig) (GenerationRecord, error) {
	var zero GenerationRecord
	if ctx == nil || ctx.Err() != nil || !cfg.Initial.Valid() || !cfg.Initial.Staged() ||
		!filepath.IsAbs(cfg.StateDir) || filepath.Clean(cfg.StateDir) != cfg.StateDir || cfg.StateDir == "/" {
		return zero, ErrConflict
	}
	scope := ScopeKey(cfg.Initial)
	allocSHA := cfg.Initial.Digest()
	genesis := CheckpointDigest(scope, 1, allocSHA, "")
	head := writeranchor.Head{Epoch: 1, CheckpointSHA256: genesis}
	rec := GenerationRecord{
		ScopeKey:         scope,
		Epoch:            1,
		AllocationSHA256: allocSHA,
		Allocation:       cfg.Initial,
		Head:             head,
	}
	if !rec.Valid() {
		return zero, ErrConflict
	}
	if cfg.HeadStorePath != "" && (cfg.HeadBinding == cfg.Binding || requireSeparateDevices(filepath.Dir(cfg.JournalPath), filepath.Dir(cfg.HeadStorePath)) != nil) {
		return zero, ErrConflict
	}
	if err := writeranchor.Initialize(ctx, cfg.JournalPath, cfg.Binding, head); err != nil {
		return zero, ErrConflict
	}
	if cfg.HeadStorePath != "" {
		if cfg.HeadStorePath == cfg.JournalPath || cfg.HeadBinding == cfg.Binding {
			return zero, ErrConflict
		}
		if err := writeranchor.Initialize(ctx, cfg.HeadStorePath, cfg.HeadBinding, head); err != nil {
			return zero, ErrConflict
		}
		if err := requireSeparateDevices(cfg.JournalPath, cfg.HeadStorePath); err != nil {
			return zero, err
		}
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if err := writeGenerationRecord(dir, rec); err != nil {
		return zero, err
	}
	return rec, nil
}

func requireSeparateDevices(leftPath, rightPath string) error {
	var left, right syscall.Stat_t
	if syscall.Lstat(leftPath, &left) != nil || syscall.Lstat(rightPath, &right) != nil || left.Dev == right.Dev {
		return ErrUnavailable
	}
	return nil
}

func openStateDir(path string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, ErrUnavailable
	}
	return os.NewFile(uintptr(fd), "dir-fence-state"), nil
}

func recordFileName(epoch uint64) string {
	return fmt.Sprintf("gen-%d.json", epoch)
}

func writeGenerationRecord(dir *os.File, rec GenerationRecord) error {
	return writeNamedRecord(dir, recordFileName(rec.Epoch), rec)
}
func writeNamedRecord(dir *os.File, name string, rec GenerationRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil || len(raw) == 0 || len(raw) > maxRecordBytes {
		return ErrConflict
	}
	dfd := int(dir.Fd())
	tmp := ".writing-" + rand.Text()
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrConflict
	}
	defer unix.Unlinkat(dfd, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	n, err := f.Write(raw)
	if err != nil || n != len(raw) || f.Sync() != nil {
		_ = f.Close()
		return ErrConflict
	}
	if f.Close() != nil || unix.Renameat2(dfd, tmp, dfd, name, unix.RENAME_NOREPLACE) != nil || dir.Sync() != nil {
		return ErrConflict
	}
	return nil
}

func readGenerationRecord(dir *os.File, epoch uint64) (GenerationRecord, error) {
	return readNamedRecord(dir, recordFileName(epoch), epoch)
}
func readNamedRecord(dir *os.File, name string, epoch uint64) (GenerationRecord, error) {
	var zero GenerationRecord
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return zero, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), recordFileName(epoch))
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size <= 0 || st.Size > maxRecordBytes {
		return zero, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil || int64(len(raw)) != st.Size {
		return zero, ErrConflict
	}
	var rec GenerationRecord
	if json.Unmarshal(raw, &rec) != nil || !rec.Valid() || rec.Epoch != epoch {
		return zero, ErrConflict
	}
	canonical, err := json.Marshal(rec)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrConflict
	}
	return rec, nil
}

// OpenConfig opens an already-provisioned independent generation fence.
type OpenConfig struct {
	JournalPath   string
	HeadStorePath string // optional separate-device monotonic head store
	StateDir      string
	Binding       writeranchor.Binding
	HeadBinding   writeranchor.Binding
	PinnedHead    writeranchor.Head // independently reviewed startup head pin
	HoldTTL       time.Duration
}

type dispatchHold struct {
	peer          string
	allocationSHA string
	epoch         uint64
	expiresAt     time.Time
}

// Service owns the monotonic generation state and serializes active
// constructive dispatch holds against generation promotion.
type Service struct {
	journal   *writeranchor.Store
	headStore *writeranchor.Store
	stateDir  *os.File
	holdTTL   time.Duration

	mu      sync.Mutex
	current GenerationRecord
	holds   map[string]dispatchHold // holdID -> active constructive dispatch hold
	now     func() time.Time
}

// Open validates the provisioned journal, optional separate-device head store,
// independently pinned startup head, and immutable generation record.
func Open(ctx context.Context, cfg OpenConfig) (*Service, error) {
	if ctx == nil || ctx.Err() != nil || cfg.PinnedHead.Epoch == 0 || !validHex32(cfg.PinnedHead.CheckpointSHA256) {
		return nil, ErrUnavailable
	}
	ttl := cfg.HoldTTL
	if ttl <= 0 || ttl > maxHoldTTL {
		ttl = defaultHoldTTL
	}
	journal, err := writeranchor.Open(ctx, cfg.JournalPath, cfg.Binding, true)
	if err != nil {
		return nil, ErrUnavailable
	}
	published, err := journal.Published(ctx)
	if err != nil || published != cfg.PinnedHead {
		_ = journal.Close()
		return nil, ErrConflict
	}
	var headStore *writeranchor.Store
	if cfg.HeadStorePath != "" {
		if err := requireSeparateDevices(cfg.JournalPath, cfg.HeadStorePath); err != nil {
			_ = journal.Close()
			return nil, err
		}
		headStore, err = writeranchor.Open(ctx, cfg.HeadStorePath, cfg.HeadBinding, true)
		if err != nil {
			_ = journal.Close()
			return nil, ErrUnavailable
		}
		headPub, err := headStore.Published(ctx)
		if err != nil || headPub != cfg.PinnedHead {
			_ = headStore.Close()
			_ = journal.Close()
			return nil, ErrConflict
		}
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		if headStore != nil {
			_ = headStore.Close()
		}
		_ = journal.Close()
		return nil, err
	}
	rec, err := readGenerationRecord(dir, published.Epoch)
	if err != nil || rec.Head != published || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = dir.Close()
		if headStore != nil {
			_ = headStore.Close()
		}
		_ = journal.Close()
		return nil, ErrConflict
	}
	return &Service{
		journal:   journal,
		headStore: headStore,
		stateDir:  dir,
		holdTTL:   ttl,
		current:   rec,
		holds:     make(map[string]dispatchHold),
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// Preflight performs a strictly read-only check of the provisioned generation
// fence and returns the current verified GenerationRecord.
func Preflight(ctx context.Context, cfg OpenConfig) (GenerationRecord, error) {
	if ctx == nil || ctx.Err() != nil {
		return GenerationRecord{}, ErrUnavailable
	}
	journal, err := writeranchor.Open(ctx, cfg.JournalPath, cfg.Binding, false)
	if err != nil {
		return GenerationRecord{}, ErrUnavailable
	}
	defer journal.Close()
	published, err := journal.Published(ctx)
	if err != nil || (cfg.PinnedHead.Epoch != 0 && published != cfg.PinnedHead) {
		return GenerationRecord{}, ErrConflict
	}
	if cfg.HeadStorePath != "" {
		if err := requireSeparateDevices(cfg.JournalPath, cfg.HeadStorePath); err != nil {
			return GenerationRecord{}, err
		}
		hs, err := writeranchor.Open(ctx, cfg.HeadStorePath, cfg.HeadBinding, false)
		if err != nil {
			return GenerationRecord{}, ErrUnavailable
		}
		headPub, hErr := hs.Published(ctx)
		_ = hs.Close()
		if hErr != nil || headPub != published {
			return GenerationRecord{}, ErrConflict
		}
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		return GenerationRecord{}, err
	}
	defer dir.Close()
	rec, err := readGenerationRecord(dir, published.Epoch)
	proposed, statErr := recordExists(dir, recordFileName(published.Epoch+1))
	if err != nil || rec.Head != published || statErr != nil || proposed {
		return GenerationRecord{}, ErrConflict
	}
	return rec, nil
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	if s.stateDir != nil {
		first = s.stateDir.Close()
		s.stateDir = nil
	}
	if s.headStore != nil {
		if err := s.headStore.Close(); err != nil && first == nil {
			first = err
		}
		s.headStore = nil
	}
	if s.journal != nil {
		if err := s.journal.Close(); err != nil && first == nil {
			first = err
		}
		s.journal = nil
	}
	return first
}

func (s *Service) pruneExpiredLocked(now time.Time) {
	for id, h := range s.holds {
		if !now.Before(h.expiresAt) {
			delete(s.holds, id)
		}
	}
}

func (s *Service) verifyStoresCurrentLocked(ctx context.Context) error {
	if exists, err := recordExists(s.stateDir, recordFileName(s.current.Epoch+1)); err != nil {
		return err
	} else if exists {
		rec, err := readGenerationRecord(s.stateDir, s.current.Epoch+1)
		if err != nil || finishPromotion(ctx, s.journal, s.headStore, s.current, rec) != nil {
			return ErrConflict
		}
		s.current = rec
	}
	pub, err := s.journal.Published(ctx)
	if err != nil || pub != s.current.Head {
		return ErrConflict
	}
	if s.headStore != nil {
		hPub, err := s.headStore.Published(ctx)
		if err != nil || hPub != s.current.Head {
			return ErrConflict
		}
	}
	return nil
}

// Current returns the currently active generation record after re-verifying
// the underlying monotonic anchor store(s).
func (s *Service) Current(ctx context.Context) (GenerationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyStoresCurrentLocked(ctx); err != nil {
		return GenerationRecord{}, err
	}
	return s.current, nil
}

// VerifyCurrent verifies that a is the exact currently active generation in
// the independent fence anchor.
func (s *Service) VerifyCurrent(ctx context.Context, a nativeidentity.DirAllocation) (writeranchor.Head, error) {
	if !a.Valid() || !a.Staged() {
		return writeranchor.Head{}, ErrSuperseded
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyStoresCurrentLocked(ctx); err != nil {
		return writeranchor.Head{}, err
	}
	if s.current.Allocation != a || s.current.AllocationSHA256 != a.Digest() {
		return writeranchor.Head{}, ErrSuperseded
	}
	return s.current.Head, nil
}

type DispatchLease struct {
	HoldID           string            `json:"hold_id"`
	AllocationSHA256 string            `json:"allocation_sha256"`
	Head             writeranchor.Head `json:"head"`
	ExpiresAt        time.Time         `json:"expires_at"`
}

// AcquireDispatch registers an active constructive dispatch hold for the
// current generation. While any hold is active, Promote is refused.
func (s *Service) AcquireDispatch(ctx context.Context, a nativeidentity.DirAllocation) (DispatchLease, error) {
	return s.acquireDispatch(ctx, "", a)
}

func (s *Service) acquireDispatch(ctx context.Context, peer string, a nativeidentity.DirAllocation) (DispatchLease, error) {
	if !a.Valid() || !a.Staged() {
		return DispatchLease{}, ErrSuperseded
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyStoresCurrentLocked(ctx); err != nil {
		return DispatchLease{}, err
	}
	if s.current.Allocation != a || s.current.AllocationSHA256 != a.Digest() {
		return DispatchLease{}, ErrSuperseded
	}
	now := s.now()
	s.pruneExpiredLocked(now)
	id, err := randomID()
	if err != nil {
		return DispatchLease{}, err
	}
	exp := now.Add(s.holdTTL)
	s.holds[id] = dispatchHold{
		peer:          peer,
		allocationSHA: s.current.AllocationSHA256,
		epoch:         s.current.Epoch,
		expiresAt:     exp,
	}
	return DispatchLease{
		HoldID:           id,
		AllocationSHA256: s.current.AllocationSHA256,
		Head:             s.current.Head,
		ExpiresAt:        exp,
	}, nil
}

// RenewDispatch extends an active hold only if the hold exists, has not
// expired, and the allocation is still the current monotonic generation.
func (s *Service) RenewDispatch(ctx context.Context, holdID string, a nativeidentity.DirAllocation) (DispatchLease, error) {
	return s.renewDispatch(ctx, "", holdID, a)
}

func (s *Service) renewDispatch(ctx context.Context, peer, holdID string, a nativeidentity.DirAllocation) (DispatchLease, error) {
	if !validHex32(holdID) || !a.Valid() || !a.Staged() {
		return DispatchLease{}, ErrSuperseded
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyStoresCurrentLocked(ctx); err != nil {
		return DispatchLease{}, err
	}
	now := s.now()
	s.pruneExpiredLocked(now)
	h, ok := s.holds[holdID]
	if !ok || h.peer != peer || h.epoch != s.current.Epoch || h.allocationSHA != a.Digest() || s.current.Allocation != a {
		return DispatchLease{}, ErrSuperseded
	}
	exp := now.Add(s.holdTTL)
	h.expiresAt = exp
	s.holds[holdID] = h
	return DispatchLease{
		HoldID:           holdID,
		AllocationSHA256: s.current.AllocationSHA256,
		Head:             s.current.Head,
		ExpiresAt:        exp,
	}, nil
}

// ReleaseDispatch drops an active dispatch hold cleanly.
func (s *Service) ReleaseDispatch(holdID string) {
	_ = s.releaseDispatch("", holdID)
}

func (s *Service) releaseDispatch(peer, holdID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.holds[holdID]; ok && h.peer != peer {
		return ErrConflict
	}
	delete(s.holds, holdID)
	return nil
}

// Promote atomically advances the independent generation fence from
// previousAllocationSHA to next. It refuses promotion while any constructive
// dispatch hold is active, enforces distinct successor domain/daemon/mount/file
// identity, advances the monotonic writeranchor store(s), and writes the
// immutable generation record.
func (s *Service) Promote(ctx context.Context, previousAllocationSHA string, next nativeidentity.DirAllocation) (GenerationRecord, error) {
	var zero GenerationRecord
	if ctx == nil || ctx.Err() != nil || !validHex32(previousAllocationSHA) || !next.Valid() || !next.Staged() {
		return zero, ErrConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyStoresCurrentLocked(ctx); err != nil {
		return zero, err
	}
	now := s.now()
	s.pruneExpiredLocked(now)
	if len(s.holds) > 0 {
		return zero, ErrDispatchActive
	}
	cur := s.current
	if cur.Allocation == next && cur.PreviousAllocationSHA == previousAllocationSHA {
		return cur, nil
	}
	if cur.AllocationSHA256 != previousAllocationSHA || cur.ScopeKey != ScopeKey(next) {
		return zero, ErrConflict
	}
	b := cur.Allocation
	if next.DomainID == b.DomainID || next.NativeServerKey == b.NativeServerKey ||
		next.OwnerIncarnation == b.OwnerIncarnation || next.OwnerScopeSHA256 == b.OwnerScopeSHA256 ||
		next.FilesystemUUID == b.FilesystemUUID || next.ID == b.ID ||
		(next.BootID == b.BootID && (next.SourceDirectory.MountID == b.SourceDirectory.MountID ||
			(next.BackingFile.Inode == b.BackingFile.Inode &&
				next.BackingFile.DeviceMajor == b.BackingFile.DeviceMajor &&
				next.BackingFile.DeviceMinor == b.BackingFile.DeviceMinor))) {
		return zero, ErrConflict
	}
	nextEpoch := cur.Epoch + 1
	nextSHA := next.Digest()
	nextCheckpoint := CheckpointDigest(cur.ScopeKey, nextEpoch, nextSHA, previousAllocationSHA)
	nextHead := writeranchor.Head{Epoch: nextEpoch, CheckpointSHA256: nextCheckpoint}
	rec := GenerationRecord{
		ScopeKey:              cur.ScopeKey,
		Epoch:                 nextEpoch,
		AllocationSHA256:      nextSHA,
		PreviousAllocationSHA: previousAllocationSHA,
		Allocation:            next,
		Head:                  nextHead,
	}
	if err := writeGenerationRecord(s.stateDir, rec); err != nil {
		return zero, err
	}
	if err := finishPromotion(ctx, s.journal, s.headStore, cur, rec); err != nil {
		return zero, err
	}
	s.current = rec
	return rec, nil
}
