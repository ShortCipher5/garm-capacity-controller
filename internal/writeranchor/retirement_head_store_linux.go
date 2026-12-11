//go:build linux

package writeranchor

import (
	"context"
	"golang.org/x/sys/unix"
	"syscall"
)

// RetirementHeadBinding computes the binding to explicitly provision on a
// separate backup and restore domain. The immutable scope binds the exact
// enrolled owner certificate and process generation. Authority and lineage
// must be reviewed identities, not values read from either journal.
func RetirementHeadBinding(e RetirementEnrollment, authority, lineage string) (Binding, error) {
	b := Binding{Authority: authority, Lineage: lineage, Scope: retirementHash("garm-retirement-head-enrollment/v1",
		e.Binding.Authority, e.Binding.Scope, e.Binding.Lineage, e.OwnerSPKISHA256, e.OwnerGeneration)}
	if !e.valid() || !b.valid() || b.Authority == e.Binding.Authority || b.Lineage == e.Binding.Lineage {
		return Binding{}, ErrConflict
	}
	return b, nil
}

// ProvisionedRetirementHeads only operates an explicitly initialized head
// store. The operator must keep its mount and backup lifecycle independent
// of the retirement journal and controller; device separation alone does
// not qualify an installation.
type ProvisionedRetirementHeads struct {
	store    *Store
	enrolled RetirementEnrollment
}

func OpenProvisionedRetirementHeads(ctx context.Context, path string, enrolled RetirementEnrollment, authority, lineage string, pinned Head, retirementJournal *Store) (*ProvisionedRetirementHeads, error) {
	return openProvisionedRetirementHeads(ctx, path, enrolled, authority, lineage, pinned, retirementJournal, separateRetirementDevices)
}

func separateRetirementDevices(journal, heads *Store) bool {
	left, lok := journal.file.Sys().(*syscall.Stat_t)
	right, rok := heads.file.Sys().(*syscall.Stat_t)
	if !lok || !rok || left == nil || right == nil || left.Dev == right.Dev {
		return false
	}
	for _, p := range []string{journal.path, heads.path} {
		var fs unix.Statfs_t
		if unix.Statfs(p, &fs) != nil || fs.Type == unix.TMPFS_MAGIC {
			return false
		}
	}
	return true
}

func openProvisionedRetirementHeads(ctx context.Context, path string, enrolled RetirementEnrollment, authority, lineage string, pinned Head, retirementJournal *Store, separateDevices func(*Store, *Store) bool) (*ProvisionedRetirementHeads, error) {
	if ctx == nil || ctx.Err() != nil || !pinned.valid() || retirementJournal == nil ||
		retirementJournal.binding != enrolled.Binding || !retirementJournal.current() {
		return nil, ErrUnavailable
	}
	journalHead, journalErr := retirementJournal.Published(ctx)
	if journalErr != nil || journalHead != pinned {
		return nil, ErrConflict
	}
	b, err := RetirementHeadBinding(enrolled, authority, lineage)
	if err != nil {
		return nil, err
	}
	heads, err := Open(ctx, path, b, true)
	if err != nil {
		return nil, err
	}
	if !separateDevices(retirementJournal, heads) {
		_ = heads.Close()
		return nil, ErrUnavailable
	}
	actual, err := heads.Published(ctx)
	if err != nil || actual != pinned {
		_ = heads.Close()
		return nil, ErrConflict
	}
	return &ProvisionedRetirementHeads{store: heads, enrolled: enrolled}, nil
}

func (h *ProvisionedRetirementHeads) authorized(binding Binding, generation string) bool {
	return h != nil && h.store != nil && binding == h.enrolled.Binding && generation == h.enrolled.OwnerGeneration
}

func (h *ProvisionedRetirementHeads) Close() error {
	if h == nil || h.store == nil {
		return nil
	}
	return h.store.Close()
}

func (h *ProvisionedRetirementHeads) CurrentRetirementHead(ctx context.Context, binding Binding, generation string) (Head, error) {
	if !h.authorized(binding, generation) {
		return Head{}, ErrConflict
	}
	return h.store.Published(ctx)
}

func (h *ProvisionedRetirementHeads) AdvanceRetirementHead(ctx context.Context, binding Binding, generation string, before, after Head) error {
	if !h.authorized(binding, generation) {
		return ErrConflict
	}
	a := Advance{Previous: before, Next: after, RequestID: retirementHash("garm-retirement-head-cas/v1", h.store.binding.Lineage,
		generation, before.CheckpointSHA256, after.CheckpointSHA256)}
	if err := h.store.Prepare(ctx, a); err != nil {
		return err
	}
	return h.store.Commit(ctx, a)
}

var _ RetirementHeadAuthority = (*ProvisionedRetirementHeads)(nil)
