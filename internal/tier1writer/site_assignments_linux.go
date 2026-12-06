//go:build linux

package tier1writer

import (
	"context"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

const RouteSiteAssignments = "/v1/tier3/site-assignments"

type SiteAssignmentReport struct {
	WriterGeneration uint64                  `json:"writer_generation"`
	WriterLineage    string                  `json:"writer_lineage"`
	Activation       string                  `json:"activation"`
	Site             gateway.SiteAssignments `json:"site"`
}

// InstallSiteAssignmentReader checks installed inputs before the writer serves.
func (s *Server) InstallSiteAssignmentReader(ctx context.Context, source *garmapi.DemandClient) error {
	if s == nil || source == nil || ctx == nil {
		return ErrUnavailable
	}
	if _, err := s.readSiteAssignments(ctx, source); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.siteAssignments != nil {
		return ErrConflict
	}
	s.siteAssignments = source
	return nil
}

func (s *Server) readSiteAssignments(ctx context.Context, source *garmapi.DemandClient) (SiteAssignmentReport, error) {
	var empty SiteAssignmentReport
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start, auth, err := s.store.LookupTier1Activation(ctx)
	if err != nil || auth.Status != "active" || auth.Generation == 0 {
		return empty, ErrUnavailable
	}
	s.mu.Lock()
	native := s.nativeStock
	s.mu.Unlock()
	site, err := native.ReadInstalledSiteAssignments(ctx, start, source)
	if err != nil {
		return empty, ErrUnavailable
	}
	finish, current, err := s.store.LookupTier1Activation(ctx)
	if err != nil || finish.PayloadHash != start.PayloadHash || current.Status != "active" ||
		current.Generation != auth.Generation || current.AuthorityID != auth.AuthorityID || ctx.Err() != nil {
		return empty, ErrConflict
	}
	return SiteAssignmentReport{auth.Generation, start.Spec.LineageID, start.PayloadHash, site}, nil
}

func (s *Server) serveSiteAssignments(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, auth admission.Tier1WriterAuthorityState) {
	s.mu.Lock()
	source := s.siteAssignments
	s.mu.Unlock()
	switch {
	case source == nil:
		writeError(w, http.StatusNotFound, "not_found", "unknown route")
	case r.Method != http.MethodGet:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
	case role != admission.Tier1RoleOperator:
		writeError(w, http.StatusForbidden, "role_refused", "assignment roster requires the operator role")
	default:
		report, err := s.readSiteAssignments(r.Context(), source)
		if err != nil || report.WriterGeneration != auth.Generation {
			writeError(w, http.StatusServiceUnavailable, "site_assignments_unavailable", "complete current site assignments could not be verified")
			return
		}
		writeJSON(w, http.StatusOK, report)
	}
}

func (c *Client) ReadSiteAssignments(ctx context.Context) (SiteAssignmentReport, error) {
	var report SiteAssignmentReport
	if c == nil || c.lineage == "" || c.generation == 0 {
		return report, ErrConflict
	}
	if err := c.doJSON(ctx, http.MethodGet, RouteSiteAssignments, nil, &report); err != nil {
		return SiteAssignmentReport{}, err
	}
	if c.lineage != report.WriterLineage || !c.matchesGeneration(report.WriterGeneration) {
		return SiteAssignmentReport{}, ErrConflict
	}
	return report, nil
}
