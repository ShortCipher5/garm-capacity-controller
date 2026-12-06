//go:build linux

package jobobserver

import (
	"context"
	"time"
)

// StartBoundTier1 starts the core writer-owned observer, not the optional
// usage bridge. Check the exact generation and authority before startup and
// relinquish this reader when that writer is fenced/replaced. RecordTier1NativeJob
// independently makes the same generation check inside settlement.
func (s *Service) StartBoundTier1(parent context.Context, authorityID string) (func(), error) {
	noop := func() {}
	if s == nil || s.store == nil || parent == nil || parent.Err() != nil || s.writerGeneration == 0 || authorityID == "" {
		return noop, ErrConfiguration
	}
	current := func(ctx context.Context) bool {
		_, active, err := s.store.LookupTier1Activation(ctx)
		return err == nil && active.Status == "active" && active.Generation == s.writerGeneration && active.AuthorityID == authorityID
	}
	if !current(parent) {
		return noop, ErrConfiguration
	}
	life, cancel := context.WithCancel(parent)
	done, watchDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-ticker.C:
				probe, stop := context.WithTimeout(life, 2*time.Second)
				active := current(probe)
				stop()
				if !active {
					cancel()
					return
				}
			}
		}
	}()
	go func() { defer close(done); defer cancel(); _ = s.Run(life) }()
	return func() { cancel(); <-done; <-watchDone }, nil
}
