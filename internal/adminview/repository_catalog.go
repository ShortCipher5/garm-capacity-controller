package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/githubappcatalog"
)

const (
	repositoryCatalogPath        = "/admin/api/v1/github-repository-catalog"
	repositoryCatalogTimeout     = 12 * time.Second // Fits the existing 15 s admin WriteTimeout.
	maxRepositoryCatalogResponse = 384 << 10
	maxRepositoryCatalogRows     = 1000
)

// RepositoryCatalogSource is the optional owner-authorized read surface; it
// has no registration, setup, journal, admission or write capability.
type RepositoryCatalogSource interface {
	List(context.Context) ([]githubappcatalog.Repository, error)
	Review(context.Context, int64) (githubappcatalog.RepositoryReview, error)
}

type repositoryCatalogView struct {
	source  RepositoryCatalogSource
	ownerID int64
}

func (h *Handler) SetRepositoryCatalog(source RepositoryCatalogSource, ownerID int64) error {
	if h == nil || source == nil || ownerID <= 0 || h.repositoryCatalog != nil {
		return ErrConfiguration
	}
	h.repositoryCatalog = &repositoryCatalogView{source: source, ownerID: ownerID}
	return nil
}

type repositoryCatalogRow struct {
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Owner   string `json:"owner"`
	Name    string `json:"name"`
}

type repositoryCatalogList struct {
	RegistrationAvailable bool                   `json:"registration_available"`
	Repositories          []repositoryCatalogRow `json:"repositories"`
}

type repositoryCatalogReview struct {
	RegistrationAvailable bool                 `json:"registration_available"`
	Repository            repositoryCatalogRow `json:"repository"`
	Archived              bool                 `json:"archived"`
	Disabled              bool                 `json:"disabled"`
}

func catalogRow(r githubappcatalog.Repository, ownerID int64) (repositoryCatalogRow, bool) {
	name := func(s string, owner bool) bool {
		if s == "" || len(s) > 100 || s == "." || s == ".." {
			return false
		}
		for i, c := range s {
			alpha := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
			if !alpha && (owner && i == 0 || c != '.' && c != '-' && c != '_') {
				return false
			}
		}
		return true
	}
	if r.ID <= 0 || r.OwnerID != ownerID || !name(r.Owner, true) || !name(r.Name, false) {
		return repositoryCatalogRow{}, false
	}
	return repositoryCatalogRow{ID: strconv.FormatInt(r.ID, 10), OwnerID: strconv.FormatInt(r.OwnerID, 10), Owner: r.Owner, Name: r.Name}, true
}

func (h *Handler) serveRepositoryCatalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.repositoryCatalog == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.RawPath != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), repositoryCatalogTimeout)
	defer cancel()
	hidden := h.repositoryCatalog
	var response any
	if r.URL.Path == repositoryCatalogPath {
		rows, err := hidden.source.List(ctx)
		if err != nil || rows == nil || len(rows) > maxRepositoryCatalogRows {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		view := repositoryCatalogList{Repositories: make([]repositoryCatalogRow, 0, len(rows))}
		var last int64
		for _, raw := range rows {
			row, ok := catalogRow(raw, hidden.ownerID)
			if !ok || raw.ID <= last {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			last = raw.ID
			view.Repositories = append(view.Repositories, row)
		}
		response = view
	} else {
		part := strings.TrimPrefix(r.URL.Path, repositoryCatalogPath+"/")
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != part {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		review, err := hidden.source.Review(ctx, id)
		row, ok := catalogRow(review.Repository, hidden.ownerID)
		if err != nil || !ok || review.Repository.ID != id {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		response = repositoryCatalogReview{Repository: row, Archived: review.Archived, Disabled: review.Disabled}
	}
	raw, err := json.Marshal(response)
	if err != nil || len(raw) > maxRepositoryCatalogResponse || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(raw)
}
