//go:build linux

package admission

// MatchesDisposablePreview reports only immutable registration ownership. It
// neither vouches for freshness nor substitutes for CorroborateCounterLaunch.
func (r NativeCounterRegistration) MatchesDisposablePreview(s *SQLiteStore, permit string) bool {
	return s != nil && r.state != nil && r.state.store == s && r.state.permit == permit && permit != ""
}
