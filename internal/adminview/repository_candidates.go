package adminview

import (
	"context"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const repositoryReviewPrefix = "/admin/api/v1/repository-candidates/review/"

type repositoryCandidateReviewer interface {
	Review(context.Context, int64) (demandrepair.RepositoryReview, error)
}
type RepositoryCatalogReader interface {
	List(context.Context) ([]demandrepair.InstallationRepository, error)
}

// SetRepositoryCatalog installs a GET-only reader before the handler is served.
// No API credential or management interface is passed to this package.
func (h *Handler) SetRepositoryCatalog(reader RepositoryCatalogReader) error {
	if reader == nil || h.repositoryCatalog != nil {
		return ErrConfiguration
	}
	h.repositoryCatalog = reader
	h.repoCatalogGate = make(chan struct{}, 1)
	return nil
}
func (h *Handler) serveRepositoryCandidates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !adminAuthenticated(r, h.tokenHash) {
		http.Error(w, "read authorization required", 401)
		return
	}
	if h.repositoryCatalog == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET required", 405)
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "unexpected request input", 400)
		return
	}
	select {
	case h.repoCatalogGate <- struct{}{}:
		defer func() { <-h.repoCatalogGate }()
	default:
		http.Error(w, "discovery already running", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if strings.HasPrefix(r.URL.Path, repositoryReviewPrefix) {
		tail := strings.TrimPrefix(r.URL.Path, repositoryReviewPrefix)
		id, e := strconv.ParseInt(tail, 10, 64)
		if e != nil || id <= 0 || strconv.FormatInt(id, 10) != tail || r.URL.EscapedPath() != r.URL.Path {
			http.Error(w, "invalid GitHub repository ID", 400)
			return
		}
		reader, ok := h.repositoryCatalog.(repositoryCandidateReviewer)
		if !ok {
			http.Error(w, "repository review unavailable", 503)
			return
		}
		v, e := reader.Review(ctx, id)
		if e != nil || ctx.Err() != nil || v.Repository.ID != id || v.Repository.OwnerID <= 0 {
			http.Error(w, "installation repository review unavailable", 503)
			return
		}
		json.NewEncoder(w).Encode(struct {
			ID                    string `json:"github_id"`
			OwnerID               string `json:"github_owner_id"`
			Owner                 string `json:"owner"`
			Name                  string `json:"name"`
			Archived              bool   `json:"archived"`
			Disabled              bool   `json:"disabled"`
			RegistrationAvailable bool   `json:"registration_available"`
		}{tail, strconv.FormatInt(v.Repository.OwnerID, 10), v.Repository.Owner, v.Repository.Name, v.Archived, v.Disabled, false})
		return
	}
	rows, e := h.repositoryCatalog.List(ctx)
	if e != nil || ctx.Err() != nil || len(rows) > 1000 {
		http.Error(w, "installation repository discovery unavailable", 503)
		return
	}
	type candidate struct {
		ID    string `json:"github_id"`
		Owner string `json:"owner"`
		Name  string `json:"name"`
	}
	list := make([]candidate, 0, len(rows))
	for _, v := range rows {
		list = append(list, candidate{strconv.FormatInt(v.ID, 10), v.Owner, v.Name})
	}
	json.NewEncoder(w).Encode(struct {
		Repositories          []candidate `json:"repositories"`
		RegistrationAvailable bool        `json:"registration_available"`
	}{list, false})
}
