package demandobserver

import (
	"context"
	"strings"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// FleetJobSources is owned by one writer. New approvals can bind an additional
// exact repository but must never replace the reader for a running assignment.
type FleetJobSources struct {
	mu          sync.RWMutex
	base        *CIHealthSource
	history     *CIHealthSource
	openHistory func([]demandrepair.Repository) (*demandrepair.GitHubClient, error)
	open        func([]demandrepair.Repository) (*demandrepair.GitHubClient, error)
	configured  []demandrepair.Repository
	readers     map[string]*CIHealthSource
	ids         map[int64]string
}

func NewFleetJobSources(c Config, in CIHealthInput) (*FleetJobSources, error) {
	f := &FleetJobSources{configured: append([]demandrepair.Repository(nil), c.Repositories...), readers: map[string]*CIHealthSource{}, ids: map[int64]string{}}
	base, err := newCIHealthSource(c, in, f)
	if err != nil || base == nil {
		return nil, ErrObserver
	}
	f.base = base
	for _, repo := range base.Repositories() {
		f.readers[repo.GarmID] = base
		f.ids[repo.GitHubID] = repo.GarmID
	}
	if err := f.replaceHistory(base.Repositories()); err != nil {
		base.Close()
		return nil, err
	}
	return f, nil
}

func (f *FleetJobSources) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.history.Close()
	for _, reader := range f.readers {
		reader.Close()
	}
}

func (f *FleetJobSources) Reader(id string) *CIHealthSource {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.readers[id]
}

// ApprovedReader is only for the protected rollout-file loader, after the exact
// commissioned scope and workflow authorization have been checked.
func (f *FleetJobSources) ApprovedReader(repo demandrepair.CIRepository, publish bool) (*CIHealthSource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.base.LifetimeActive() || repo.GitHubID <= 0 {
		return nil, ErrObserver
	}
	for _, known := range f.configured {
		if known == repo.Repository {
			continue
		}
		if known.GarmID == repo.GarmID || strings.EqualFold(known.Owner+"/"+known.Name, repo.Owner+"/"+repo.Name) {
			return nil, ErrObserver
		}
	}
	if id, ok := f.ids[repo.GitHubID]; ok {
		if id != repo.GarmID {
			return nil, ErrObserver
		}
		return f.readers[id], nil
	}
	if f.readers[repo.GarmID] != nil || len(f.readers) >= 100 {
		return nil, ErrObserver
	}
	client, err := f.open([]demandrepair.Repository{repo.Repository})
	if err != nil {
		return nil, ErrObserver
	}
	source, err := demandrepair.NewCIHealthSource(client, []demandrepair.CIRepository{repo})
	if err != nil {
		return nil, ErrObserver
	}
	if !publish {
		return nil, nil
	}
	if err := f.replaceHistory(append(f.history.Repositories(), repo)); err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(f.base.life)
	view := &CIHealthSource{life: life, cancel: cancel, client: client, source: source, queued: f.base.queued}
	f.readers[repo.GarmID] = view
	f.ids[repo.GitHubID] = repo.GarmID
	f.configured = append(f.configured, repo.Repository)
	return view, nil
}

// HistoryReader returns an immutable view of all approved repositories. Each
// successful addition retires the previous dashboard reader, including its
// link leases. Running jobs keep their original, separate reader.
func (f *FleetJobSources) HistoryReader() *CIHealthSource {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.history
}

func (f *FleetJobSources) replaceHistory(repos []demandrepair.CIRepository) error {
	approved := make([]demandrepair.Repository, len(repos))
	for i, repo := range repos {
		approved[i] = repo.Repository
	}
	client, err := f.openHistory(approved)
	if err != nil {
		return ErrObserver
	}
	source, err := demandrepair.NewCIHealthSource(client, repos)
	if err != nil || source.SourceID() != f.base.SourceID() {
		return ErrObserver
	}
	life, cancel := context.WithCancel(f.base.life)
	f.history.Close()
	f.history = &CIHealthSource{life: life, cancel: cancel, client: client, source: source, queued: make(chan struct{}, 1)}
	return nil
}
