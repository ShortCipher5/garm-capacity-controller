//go:build linux

package dirfence

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"os"
)

// ScopeEnrollment pins every authorized first-generation identity known
// before storage allocation. The immutable proposal adds measured media.
type ScopeEnrollment struct {
	Controller       string `json:"controller"`
	Repository       string `json:"repository_id"`
	Group            string `json:"group_id"`
	Pool             string `json:"pool_id"`
	Host             string `json:"host"`
	RequestKey       string `json:"request_key"`
	Domain           string `json:"domain_id"`
	NativeServerKey  string `json:"native_server_key"`
	OwnerIncarnation string `json:"owner_incarnation"`
	OwnerScope       string `json:"owner_scope_sha256"`
	PolicyDigest     string `json:"policy_digest"`
}

func (s ScopeEnrollment) Matches(a nativeidentity.DirAllocation) bool {
	return a.Valid() && a.Staged() && s.Controller == a.Controller && s.Repository == a.RepositoryID && s.Group == a.GroupID && s.Pool == a.GARMPoolID &&
		s.Host == a.Host && s.RequestKey == a.RequestKey && s.RequestKey == a.ID && s.Domain == a.DomainID && s.NativeServerKey == a.NativeServerKey &&
		s.OwnerIncarnation == a.OwnerIncarnation && s.OwnerScope == a.OwnerScopeSHA256 && s.PolicyDigest == a.PolicyDigest
}

// ImportedHead resolves a commissioned, independently retained monotonic head.
// Both stores must already exist on separate devices and agree. Verify the
// immutable record chain down to the independently pinned host genesis.
func ImportedHead(ctx context.Context, cfg OpenConfig, initial nativeidentity.DirAllocation) (writeranchor.Head, error) {
	var zero writeranchor.Head
	if cfg.HeadStorePath == "" || cfg.JournalPath == cfg.HeadStorePath || cfg.Binding == cfg.HeadBinding || !initial.Valid() || !initial.Staged() {
		return zero, ErrConflict
	}
	cfg.PinnedHead = zero
	latest, err := Preflight(ctx, cfg)
	if err != nil {
		return zero, err
	}
	if latest.ScopeKey != ScopeKey(initial) {
		return zero, ErrConflict
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if err := verifyGenesis(ctx, dir, latest, initial); err != nil {
		return zero, err
	}
	return latest.Head, nil
}

func verifyGenesis(ctx context.Context, dir *os.File, latest GenerationRecord, initial nativeidentity.DirAllocation) error {
	current := latest
	for current.Epoch > 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		previous, err := readGenerationRecord(dir, current.Epoch-1)
		if err != nil || !previous.Valid() || previous.ScopeKey != latest.ScopeKey || previous.Epoch != current.Epoch-1 || previous.AllocationSHA256 != current.PreviousAllocationSHA {
			return ErrConflict
		}
		current = previous
	}
	if current.Allocation != initial {
		return ErrConflict
	}
	return nil
}
