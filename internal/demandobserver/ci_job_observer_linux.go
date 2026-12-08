//go:build linux

package demandobserver

import (
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
)

// BindTier1JobObserver uses the same approved GitHub client and numeric
// repositories as timing history, so completion keys cannot come from a
// separate credential or timing source.
func (s *CIHealthSource) BindTier1JobObserver(store *admission.SQLiteStore, generation uint64, owners []jobobserver.Owner, interval, lookback time.Duration) (*jobobserver.Service, error) {
	if !s.LifetimeActive() || store == nil || !store.ActiveTier1WriterBound() || generation == 0 {
		return nil, ErrObserver
	}
	repositories := s.Repositories()
	exact := make(map[string]int64, len(repositories))
	locators := make([]demandrepair.Repository, 0, len(repositories))
	for _, repo := range repositories {
		exact[repo.GarmID] = repo.GitHubID
		locators = append(locators, repo.Repository)
	}
	return jobobserver.New(jobobserver.Configuration{
		Store: store, GitHub: s.client, Repositories: locators, ExactRepositoryIDs: exact,
		Owners: owners, Lookback: lookback, Interval: interval, WriterGeneration: generation,
	})
}
