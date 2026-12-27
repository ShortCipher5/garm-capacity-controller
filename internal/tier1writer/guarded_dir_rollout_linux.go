//go:build linux

package tier1writer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
)

const (
	// GuardedDirModeObservationOnly is strictly for setup and troubleshooting.
	// New admissions, grants, and CREATEs are refused while status, drain,
	// retirement, and exact charge reconciliation remain available.
	GuardedDirModeObservationOnly = "observation_only"

	// GuardedDirModeCommissionedLive is the normal live autoscaling mode for
	// commissioned, onboarded hosts and explicitly allowlisted numeric
	// repository and workflow IDs.
	GuardedDirModeCommissionedLive = "commissioned_live"
)

var (
	ErrRolloutPolicyInvalid           = errors.New("guarded dir rollout policy invalid; hold admission")
	ErrRolloutObservationOnly         = errors.New("guarded dir rollout in observation_only mode; new admissions held")
	ErrRolloutHostUnqualified         = errors.New("host is not commissioned and eligible for guarded dir live scaling")
	ErrRolloutRepositoryDenied        = errors.New("numeric repository ID is not in the guarded dir allowlist")
	ErrRolloutWorkflowDenied          = errors.New("numeric workflow ID is not in the guarded dir allowlist")
	ErrArbitrarySharedWorkflowsDenied = errors.New("arbitrary shared workflows remain disabled; explicit numeric workflow allowlist required")
)

// GuardedDirHostAdmission records a host that passed repeatable onboarding
// checks and coexistence/dedicated-host verification.
type GuardedDirHostAdmission struct {
	Host                   string `json:"host"`
	HostMode               string `json:"host_mode"`
	OnboardingConfigSHA256 string `json:"onboarding_config_sha256"`
	Eligible               bool   `json:"eligible"`
	Commissioned           bool   `json:"commissioned"`
	// ProspectiveBirth authorizes only a verified first reservation and
	// staging, not a runner grant, launch or successor.
	ProspectiveBirth bool `json:"prospective_birth,omitempty"`
}

func validHexDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == s &&
		s != "0000000000000000000000000000000000000000000000000000000000000000"
}

func validSortedPositiveInt64(ids []int64, limit int) bool {
	if len(ids) == 0 || len(ids) > limit {
		return false
	}
	var prev int64
	for _, id := range ids {
		if id <= 0 || id <= prev {
			return false
		}
		prev = id
	}
	return true
}

func (h GuardedDirHostAdmission) Valid(expectedHost string) bool {
	return h.Host != "" && h.Host == expectedHost &&
		(h.HostMode == dircustody.HostModeCoexistenceScoped || h.HostMode == dircustody.HostModeDedicated) &&
		validHexDigest(h.OnboardingConfigSHA256)
}

// GuardedDirRolloutPolicy enforces explicit rollout controls for guarded-dir
// live scaling:
//   - explicit sorted allowlist of numeric GitHub repository IDs
//   - explicit sorted allowlist of numeric GitHub workflow IDs
//   - hard rejection of arbitrary shared workflows
//   - strict host onboarding/commissioning eligibility gate
//   - separation of observation_only (setup/troubleshooting) from
//     commissioned_live (normal autoscaling after commissioning)
type GuardedDirRolloutPolicy struct {
	Mode                          string                             `json:"mode"`
	AllowedRepositoryIDs          []int64                            `json:"allowed_repository_ids"`
	AllowedWorkflowIDs            []int64                            `json:"allowed_workflow_ids"`
	AllowArbitrarySharedWorkflows bool                               `json:"allow_arbitrary_shared_workflows,omitempty"`
	AdmittedHosts                 map[string]GuardedDirHostAdmission `json:"admitted_hosts"`
}

// Validate checks rollout policy invariants without authorizing any admission.
func (p GuardedDirRolloutPolicy) Validate() error {
	if p.AllowArbitrarySharedWorkflows {
		return ErrArbitrarySharedWorkflowsDenied
	}
	if p.Mode != GuardedDirModeObservationOnly && p.Mode != GuardedDirModeCommissionedLive {
		return ErrRolloutPolicyInvalid
	}
	if !validSortedPositiveInt64(p.AllowedRepositoryIDs, 64) {
		return ErrRolloutRepositoryDenied
	}
	if !validSortedPositiveInt64(p.AllowedWorkflowIDs, 64) {
		return ErrRolloutWorkflowDenied
	}
	for host, adm := range p.AdmittedHosts {
		if !adm.Valid(host) || (adm.ProspectiveBirth && (adm.Eligible || adm.Commissioned)) {
			return ErrRolloutHostUnqualified
		}
	}
	return nil
}

// CommissionedLiveReady reports whether the rollout policy is valid and in
// commissioned_live mode with at least one commissioned eligible host.
func (p GuardedDirRolloutPolicy) CommissionedLiveReady() bool {
	if p.Validate() != nil || p.Mode != GuardedDirModeCommissionedLive {
		return false
	}
	for _, adm := range p.AdmittedHosts {
		if adm.Eligible && adm.Commissioned {
			return true
		}
	}
	return false
}

// AuthorizeAdmission enforces host eligibility, commissioned_live mode, and
// explicit numeric repository & workflow ID allowlists before any new grant,
// placement, or CREATE is allowed. It never blocks drain, settlement,
// retirement, or charge release for already-admitted originals.
func (p GuardedDirRolloutPolicy) AuthorizeAdmission(host string, repositoryNumericID int64, workflowIDs []int64) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Mode != GuardedDirModeCommissionedLive {
		return ErrRolloutObservationOnly
	}
	adm, ok := p.AdmittedHosts[host]
	if !ok || !adm.Valid(host) || !adm.Eligible || !adm.Commissioned {
		return ErrRolloutHostUnqualified
	}
	if repositoryNumericID <= 0 || !slices.Contains(p.AllowedRepositoryIDs, repositoryNumericID) {
		return ErrRolloutRepositoryDenied
	}
	if !validSortedPositiveInt64(workflowIDs, 64) {
		return ErrRolloutWorkflowDenied
	}
	for _, wf := range workflowIDs {
		if !slices.Contains(p.AllowedWorkflowIDs, wf) {
			return ErrRolloutWorkflowDenied
		}
	}
	return nil
}

// AuthorizeProspectiveBirth checks the explicit policy and numeric allowlists.
// It grants no authority by itself: the reserve handler must also authenticate
// the exact pending scope and observe commissioning, stock and the queued job.
func (p GuardedDirRolloutPolicy) AuthorizeProspectiveBirth(host string, repositoryID int64, workflowIDs []int64) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Mode != GuardedDirModeCommissionedLive {
		return ErrRolloutObservationOnly
	}
	h, ok := p.AdmittedHosts[host]
	if !ok || !h.Valid(host) || !h.ProspectiveBirth {
		return ErrRolloutHostUnqualified
	}
	if repositoryID <= 0 || !slices.Contains(p.AllowedRepositoryIDs, repositoryID) {
		return ErrRolloutRepositoryDenied
	}
	if !validSortedPositiveInt64(workflowIDs, 64) {
		return ErrRolloutWorkflowDenied
	}
	for _, id := range workflowIDs {
		if !slices.Contains(p.AllowedWorkflowIDs, id) {
			return ErrRolloutWorkflowDenied
		}
	}
	return nil
}
