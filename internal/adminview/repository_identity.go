package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

type repositoryIdentityReader interface {
	Review(context.Context) (demandrepair.RepositoryIdentity, error)
}

func (h *Handler) SetRepositoryIdentityReader(reader repositoryIdentityReader) error {
	if reader == nil || h.repositoryIdentityReader != nil {
		return ErrConfiguration
	}
	h.repositoryIdentityReader = reader
	return nil
}

func (h *Handler) serveRepositoryIdentityReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if h.repositoryIdentityReader == nil {
		fail(http.StatusNotFound, "repository identity review unavailable")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		fail(http.StatusUnauthorized, "read token rejected")
		return
	}
	if r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fail(http.StatusBadRequest, "unexpected request input")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	v, err := h.repositoryIdentityReader.Review(ctx)
	if err != nil || ctx.Err() != nil || v.ID <= 0 || v.OwnerID <= 0 || v.Host == "" || v.Owner == "" || v.Name == "" || v.SourceID == "" || v.ObservedAt.IsZero() {
		fail(http.StatusServiceUnavailable, "exact GitHub repository identity not verified")
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		GitHubID            string    `json:"github_id"`
		OwnerID             string    `json:"github_owner_id"`
		Slug                string    `json:"slug"`
		Host                string    `json:"host"`
		SourceID            string    `json:"source_id"`
		ObservedAt          time.Time `json:"observed_at"`
		GarmBindingVerified bool      `json:"garm_binding_verified"`
		ActivationAllowed   bool      `json:"activation_allowed"`
	}{GitHubID: strconv.FormatInt(v.ID, 10), OwnerID: strconv.FormatInt(v.OwnerID, 10), Slug: v.Owner + "/" + v.Name, Host: v.Host, SourceID: v.SourceID, ObservedAt: v.ObservedAt})
}
