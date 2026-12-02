package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// repositoryPoolFenceConfiguration names the independently qualified adapter
// allowed to install the repository pool promotion fence. The fence qualifies
// the shared admission handoff that eventually enables a promoted pool; it is
// accepted only from an adapter registered in repositoryPoolFenceFactories,
// and production registers none, so every configuration is refused at startup
// and promotion keeps returning its honest 409.
type repositoryPoolFenceConfiguration struct {
	Interface string `json:"interface"`
	// Establishes maps each required adapter contract property to the
	// lowercase SHA-256 digest of its independently verified evidence.
	Establishes map[string]string `json:"establishes,omitempty"`
}

// repositoryPoolFenceFactories builds the qualified handoff fence for one
// supported adapter interface. It is deliberately empty: no upstream
// interface is qualified on this release, so the seam stays inert and
// SetRepositoryPoolFence is never reached in production.
var repositoryPoolFenceFactories = map[string]func(repositoryPoolFenceConfiguration) (admission.RepositoryPoolFence, error){}

// repositoryPoolFenceFor resolves at most one fence. A missing configuration
// installs nothing and preserves the current disabled-promotion behavior
// exactly; a present configuration without a registered, well-formed adapter
// fails closed at startup instead of being silently ignored.
func repositoryPoolFenceFor(a *adminConfiguration) (admission.RepositoryPoolFence, error) {
	if a == nil || a.GarmManagement == nil || a.GarmManagement.RepositoryPoolFence == nil {
		return nil, nil
	}
	cfg := *a.GarmManagement.RepositoryPoolFence
	if a.GarmManagement.StockRepository == nil || !fenceInterfaceName(cfg.Interface) || len(cfg.Establishes) == 0 {
		return nil, adminview.ErrConfiguration
	}
	for _, digest := range cfg.Establishes {
		if !fenceEvidenceDigest(digest) {
			return nil, adminview.ErrConfiguration
		}
	}
	factory := repositoryPoolFenceFactories[cfg.Interface]
	if factory == nil {
		return nil, adminview.ErrConfiguration
	}
	return factory(cfg)
}

func fenceInterfaceName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func fenceEvidenceDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
