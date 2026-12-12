//go:build linux

package main

import (
	"bytes"

	"path/filepath"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// One independently protected approval covers only one pool. The enrollment
// bundle and browser cannot supply an approval path, API endpoint or token.
type fleetJobApproval struct {
	PoolID     string                               `json:"pool_id"`
	Repository demandobserver.CIHealthRepositoryPin `json:"repository"`
	GitHubURL  string                               `json:"github_url"`
	Rollout    tier1writer.GuardedDirRolloutPolicy  `json:"rollout"`
}

func loadFleetJobApprovals(d *writerFleetDashboardConfig) ([]fleetJobApproval, error) {
	path := d.EnrollmentApprovalsFile
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) || !filepath.IsAbs(d.EnrollmentDir) || filepath.Clean(path) != path {
		return nil, errConfig
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, errConfig
	}
	dir, err := filepath.EvalSymlinks(d.EnrollmentDir)
	if err != nil || parent == dir || strings.HasPrefix(parent, dir+"/") {
		return nil, errConfig
	}
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return nil, errConfig
	}
	var approvals []fleetJobApproval
	if gatewayrpc.Decode(bytes.NewReader(raw), &approvals) != nil || approvals == nil || len(approvals) > 128 {
		return nil, errConfig
	}
	pools := map[string]bool{}
	hosts := map[string]tier1writer.GuardedDirHostAdmission{}
	for i, a := range approvals {
		if a.PoolID == "" || pools[a.PoolID] || a.Repository.GarmID == "" || a.Repository.GitHubID <= 0 || !a.Rollout.CommissionedLiveReady() ||
			len(a.Rollout.AdmittedHosts) != 1 || !slices.Equal(a.Rollout.AllowedRepositoryIDs, []int64{a.Repository.GitHubID}) {
			return nil, errConfig
		}
		for host, pin := range a.Rollout.AdmittedHosts {
			if old, ok := hosts[host]; ok && old != pin {
				return nil, errConfig
			}
			hosts[host] = pin
		}
		for _, prev := range approvals[:i] {
			if prev.Repository.GarmID == a.Repository.GarmID || prev.Repository.GitHubID == a.Repository.GitHubID || strings.EqualFold(prev.GitHubURL, a.GitHubURL) {
				if prev.Repository != a.Repository || prev.GitHubURL != a.GitHubURL {
					return nil, errConfig
				}
			}
		}
		pools[a.PoolID] = true
	}
	return approvals, nil
}

func exactJobReader(reader *demandobserver.CIHealthSource, cfg writerGuardedDirConfig) bool {
	id := cfg.RepositoryNumericID
	if cfg.Provider != nil {
		if id != 0 && id != cfg.Provider.RepositoryNumericID {
			return false
		}
		id = cfg.Provider.RepositoryNumericID
	}
	return reader.LifetimeActive() && slices.ContainsFunc(reader.Repositories(), func(r demandrepair.CIRepository) bool {
		return r.GarmID == cfg.Route.Allocation.RepositoryID && r.GitHubID == id && (cfg.Provider == nil || cfg.Provider.GitHubURL == "https://"+r.Host+"/"+r.Owner+"/"+r.Name)
	})
}

// Resolve startup authority or a separate exact per-pool approval. Neither
// path permits enabling writes under a startup observation-only policy.
func (m *fleetEnrollmentManager) laneAuthority(cfg writerGuardedDirConfig, approvals []fleetJobApproval, publish bool) (*tier1writer.GuardedDirRolloutPolicy, *demandobserver.CIHealthSource, error) {
	a, p := cfg.Route.Allocation, cfg.Provider
	policy := m.cfg.GuardedDirRollout
	if policy == nil || !policy.CommissionedLiveReady() || m.jobs == nil || p == nil || a.Controller != m.cfg.Controller || !cfg.LaneTemplateOnly || cfg.RetainedOnly ||
		p.RepositoryNumericID <= 0 || cfg.RepositoryNumericID != 0 && cfg.RepositoryNumericID != p.RepositoryNumericID {
		return nil, nil, errConfig
	}
	reader := m.jobs.Reader(a.RepositoryID)
	var extra *demandrepair.CIRepository
	if m.cfg.FleetDashboard.EnrollmentApprovalsFile != "" {
		index := slices.IndexFunc(approvals, func(x fleetJobApproval) bool { return x.PoolID == a.GARMPoolID })
		if index < 0 {
			return nil, nil, errConfig
		}
		x := approvals[index]
		if x.Repository.GarmID != a.RepositoryID || x.Repository.GitHubID != p.RepositoryNumericID || x.GitHubURL != p.GitHubURL || !slices.Equal(x.Rollout.AllowedWorkflowIDs, p.AllowedWorkflowIDs) {
			return nil, nil, errConfig
		}
		if old, exists := policy.AdmittedHosts[a.Host]; exists && old != x.Rollout.AdmittedHosts[a.Host] {
			return nil, nil, errConfig
		}
		policy = &x.Rollout
		if reader == nil {
			parts := strings.Split(strings.TrimPrefix(x.GitHubURL, "https://"), "/")
			if !strings.HasPrefix(x.GitHubURL, "https://") || len(parts) != 3 {
				return nil, nil, errConfig
			}
			extra = &demandrepair.CIRepository{Repository: demandrepair.Repository{GarmID: a.RepositoryID, Host: parts[0], Owner: parts[1], Name: parts[2]}, GitHubID: x.Repository.GitHubID}
		}
	}
	if policy.AuthorizeAdmission(a.Host, p.RepositoryNumericID, p.AllowedWorkflowIDs) != nil {
		return nil, nil, errConfig
	}
	if initial := cfg.InitialCommissioning; initial != nil {
		s := initial.Scope
		if s.Controller != a.Controller || s.Host != a.Host || s.GroupID != a.GroupID || s.RepositoryID != a.RepositoryID || s.PoolID != a.GARMPoolID || s.RepositoryNumericID != p.RepositoryNumericID || s.OnboardingSHA256 != policy.AdmittedHosts[a.Host].OnboardingConfigSHA256 {
			return nil, nil, errConfig
		}
	}
	if extra != nil {
		var err error
		reader, err = m.jobs.ApprovedReader(*extra, publish)
		if err != nil {
			return nil, nil, errWriterJobLifecycle
		}
		if !publish {
			return policy, nil, nil
		}
	}
	if !exactJobReader(reader, cfg) {
		return nil, nil, errWriterJobLifecycle
	}
	return policy, reader, nil
}
