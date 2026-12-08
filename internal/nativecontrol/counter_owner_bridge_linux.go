//go:build linux

package nativecontrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
)

const (
	maxOwnerCounterExecutions  = 64
	ownerCounterSampleInterval = cihealth.NativeOwnerCounterCadence
)

// ownerCounterBridge connects an executionOwner's live retained
// GuestIncarnation handles to bounded provisional counter sampling inside the
// host-domain owner process. It is strictly advisory and default-off.
//
// Custody and FD lifetime invariants:
//   - Requires a caller-supplied procfs root verified via
//     nativecapsule.QualifyHeldProcRoot (never ambient /proc or a caller path).
//   - Mints a fresh random 32-byte ownerEpoch per process; restarts without
//     proven continuity start with an empty permit map and a new epoch.
//   - Derives GuestCounterWorkload + GuestCounterOrigin exclusively from the
//     retained GuestIncarnation observed at START, never by runner name, PID,
//     or mutable UUID lookup.
//   - Holds each duplicated workload cgroup FD only for the bounded measurement
//     window (<= MaxJobResourceWindow) and closes/revokes it on fence,
//     retirement/stop, replacement, descriptor loss, timeout, or Close.
type ownerCounterBridge struct {
	domainID     string
	policyDigest string
	procRoot     *os.File
	epochRaw     [32]byte
	epochDigest  string
	interval     time.Duration

	mu      sync.Mutex
	fenced  atomic.Bool
	closed  atomic.Bool
	entries map[string]*ownerCounterEntry
	seen    map[string]bool // permanent permit tombstones
	nonces  map[string]struct{}
	reqMu   sync.Mutex // single-flight HTTP request guard

	wg sync.WaitGroup
}

type ownerCounterEntry struct {
	permit     string
	resourceID string
	openedAt   time.Time

	revoked     atomic.Bool
	cancel      context.CancelFunc
	provisional *jobcounters.OwnerProvisional
	held        jobcounters.HeldWorkload
}

func newOwnerCounterBridge(ctx context.Context, domainID, policyDigest string, procRoot *os.File) (*ownerCounterBridge, error) {
	if !hash(domainID) || !hash(policyDigest) || procRoot == nil {
		return nil, ErrControl
	}
	if err := nativecapsule.QualifyHeldProcRoot(ctx, procRoot); err != nil {
		return nil, ErrControl
	}
	return newOwnerCounterBridgeUnchecked(domainID, policyDigest, procRoot, ownerCounterSampleInterval)
}

func newOwnerCounterBridgeUnchecked(domainID, policyDigest string, procRoot *os.File, interval time.Duration) (*ownerCounterBridge, error) {
	if !hash(domainID) || !hash(policyDigest) || interval <= 0 || interval > cihealth.MaxJobResourceGap {
		return nil, ErrControl
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrControl
	}
	sum := sha256.Sum256(append([]byte("garm-owner-counter-epoch/v1\x00"), raw[:]...))
	return &ownerCounterBridge{
		domainID:     domainID,
		policyDigest: policyDigest,
		procRoot:     procRoot,
		epochRaw:     raw,
		epochDigest:  hex.EncodeToString(sum[:]),
		interval:     interval,
		entries:      make(map[string]*ownerCounterEntry),
		seen:         make(map[string]bool),
		nonces:       make(map[string]struct{}),
	}, nil
}

func (b *ownerCounterBridge) current() bool {
	return b != nil && !b.closed.Load() && !b.fenced.Load()
}

// onGuestStarted is invoked strictly after ObserveGuestIncarnation succeeds
// for a guarded START. It never alters START outcome or blocks runner
// lifecycle authority; any derivation failure simply withholds telemetry.
func (b *ownerCounterBridge) onGuestStarted(ctx context.Context, parent admission.FreshNativeClaim, guest nativeapi.GuestIncarnation, api *nativeapi.Client) {
	if b == nil || !b.current() || b.procRoot == nil || api == nil {
		return
	}
	permit := parent.Envelope.PermitID
	if !permitID(permit) || parent.Envelope.DomainID != b.domainID || parent.Envelope.PolicyDigest != b.policyDigest {
		return
	}
	workload, err := guest.ObserveCounterWorkload(ctx, b.procRoot)
	if err != nil {
		return
	}
	origin, err := workload.ObserveOrigin(ctx, api, guest)
	if err != nil {
		return
	}
	if origin.DomainID() != b.domainID || origin.PolicyDigest() != b.policyDigest || origin.ResourceID() != guest.ResourceID() {
		return
	}
	entry := &ownerCounterEntry{
		permit:     permit,
		resourceID: origin.ResourceID(),
		openedAt:   time.Now(),
	}
	expectedEpoch := b.epochDigest
	ownerCurrent := func() bool {
		if !b.current() || b.epochDigest != expectedEpoch || entry.revoked.Load() {
			return false
		}
		elapsed := time.Since(entry.openedAt)
		return elapsed >= 0 && elapsed < cihealth.MaxJobResourceWindow
	}
	held, err := jobcounters.NewNativeHeldWorkload(origin, ownerCurrent)
	if err != nil {
		return
	}
	_ = b.registerHeldWorkload(permit, held, entry)
}

// registerHeldWorkload installs a proven HeldWorkload into the bridge,
// captures the initial opening observation synchronously so the pre-start
// bracket is established immediately, and runs bounded provisional sampling
// off the runner's critical path.
func (b *ownerCounterBridge) registerHeldWorkload(permit string, held jobcounters.HeldWorkload, entry *ownerCounterEntry) error {
	if b == nil || !b.current() || !permitID(permit) || held == nil || !held.Current() {
		return ErrControl
	}
	if held.DomainID() != b.domainID || held.PolicyDigest() != b.policyDigest || held.ResourceID() == "" {
		return ErrControl
	}
	if entry == nil {
		entry = &ownerCounterEntry{permit: permit, resourceID: held.ResourceID(), openedAt: time.Now()}
	}
	entry.held = held

	entryCtx, cancel := context.WithTimeout(context.Background(), cihealth.MaxJobResourceWindow)
	entry.cancel = cancel

	prov, err := jobcounters.OpenOwnerProvisional(entryCtx, held)
	if err != nil {
		cancel()
		return ErrControl
	}
	entry.provisional = prov

	// Capture the opening observation before inserting so the pre-start bracket
	// is present as soon as START completes.
	if err := prov.Sample(entryCtx); err != nil {
		cancel()
		_ = prov.Close()
		return ErrControl
	}

	b.mu.Lock()
	if !b.current() || b.seen[permit] || len(b.entries) >= maxOwnerCounterExecutions {
		b.mu.Unlock()
		cancel()
		_ = prov.Close()
		return ErrControl
	}
	b.seen[permit] = true
	b.entries[permit] = entry
	b.wg.Add(1)
	b.mu.Unlock()

	go func() {
		defer b.wg.Done()
		defer func() {
			entry.revoked.Store(true)
			cancel()
			_ = prov.Close()
			b.mu.Lock()
			if b.entries[permit] == entry {
				delete(b.entries, permit)
			}
			b.mu.Unlock()
		}()
		ticker := time.NewTicker(b.interval)
		defer ticker.Stop()
		for {
			select {
			case <-entryCtx.Done():
				return
			case <-ticker.C:
				if !b.current() || entry.revoked.Load() {
					return
				}
				if err := prov.Sample(entryCtx); err != nil {
					return
				}
			}
		}
	}()
	return nil
}

// revokePermit permanently revokes and tombstones permit, stops its sampler,
// and closes its held duplicate workload cgroup descriptor.
func (b *ownerCounterBridge) revokePermit(permit string) {
	if b == nil || permit == "" {
		return
	}
	b.mu.Lock()
	b.seen[permit] = true
	entry := b.entries[permit]
	delete(b.entries, permit)
	b.mu.Unlock()
	if entry != nil {
		entry.revoke()
	}
}

func (e *ownerCounterEntry) revoke() {
	if e == nil {
		return
	}
	e.revoked.Store(true)
	if e.cancel != nil {
		e.cancel()
	}
	if e.provisional != nil {
		_ = e.provisional.Close()
	}
}

// Fence permanently disables this bridge (e.g. on owner fence or quarantine),
// revoking all active entries and closing all held duplicate workload FDs.
func (b *ownerCounterBridge) Fence() {
	if b == nil {
		return
	}
	b.fenced.Store(true)
	b.revokeAllEntries()
}

// Close permanently shuts down the bridge, revokes and closes all held
// duplicate workload FDs, and waits for all background sampler goroutines to
// exit. The borrowed procRoot stays caller-owned unless closed separately.
func (b *ownerCounterBridge) Close() {
	if b == nil {
		return
	}
	b.closed.Store(true)
	b.revokeAllEntries()
	b.wg.Wait()
}

func (b *ownerCounterBridge) revokeAllEntries() {
	b.mu.Lock()
	entries := make([]*ownerCounterEntry, 0, len(b.entries))
	for permit, entry := range b.entries {
		b.seen[permit] = true
		entries = append(entries, entry)
		delete(b.entries, permit)
	}
	b.mu.Unlock()
	for _, entry := range entries {
		entry.revoke()
	}
}
