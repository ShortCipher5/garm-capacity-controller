package githubappcatalog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	catalogTimeout      = 30 * time.Second
	catalogPages        = 10
	catalogPerPage      = 100
	maxCatalogLinkBytes = 8192
)

// Repository is sanitized candidate evidence, not a GARM link, credential,
// authorization, or proof of a live runner. Slugs are display data only.
type Repository struct {
	ID      int64
	OwnerID int64
	Owner   string
	Name    string
}

// RepositoryReview is a read-only observation. The flags are not permission
// grants and a failed review does not mean a repository was deleted.
type RepositoryReview struct {
	Repository Repository
	Archived   bool
	Disabled   bool
}

// List enumerates the installation's selected repositories with one scoped
// credential snapshot. An incomplete, inconsistent or oversized result is
// unavailable, not an empty list. GitHub does not promise an atomic listing.
func (i *Issuer) List(ctx context.Context) ([]Repository, error) {
	ctx, release, err := i.begin(ctx, catalogTimeout)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer release()
	lease, err := i.mint(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	rows, err := i.listCatalog(ctx, lease)
	if err != nil {
		return nil, ErrUnavailable
	}
	sort.Slice(rows, func(a, b int) bool { return rows[a].ID < rows[b].ID })
	if !lease.current(ctx, i.now()) {
		return nil, ErrUnavailable
	}
	return rows, nil
}

// Review takes only a positive repository ID. It verifies membership against
// a fresh authenticated listing and rechecks the exact ID, name and numeric
// owner using detail from the same token snapshot. No caller-provided slug,
// origin, installation or credential can select the detail request.
func (i *Issuer) Review(ctx context.Context, id int64) (RepositoryReview, error) {
	if id <= 0 {
		return RepositoryReview{}, ErrUnavailable
	}
	ctx, release, err := i.begin(ctx, catalogTimeout)
	if err != nil {
		return RepositoryReview{}, ErrUnavailable
	}
	defer release()
	lease, err := i.mint(ctx)
	if err != nil {
		return RepositoryReview{}, ErrUnavailable
	}
	rows, err := i.listCatalog(ctx, lease)
	if err != nil {
		return RepositoryReview{}, ErrUnavailable
	}
	for _, row := range rows {
		if row.ID != id {
			continue
		}
		res, err := i.catalogGET(ctx, lease, "/repos/"+row.Owner+"/"+row.Name, nil)
		if err != nil {
			return RepositoryReview{}, ErrUnavailable
		}
		meta, ok := object(res.body)
		if !ok {
			return RepositoryReview{}, ErrUnavailable
		}
		recheck, ok := decodeRepository(meta, i.binding.OwnerID)
		var archived, disabled *bool
		if !ok || recheck != row ||
			json.Unmarshal(meta["archived"], &archived) != nil || archived == nil ||
			json.Unmarshal(meta["disabled"], &disabled) != nil || disabled == nil ||
			!lease.current(ctx, i.now()) {
			return RepositoryReview{}, ErrUnavailable
		}
		return RepositoryReview{Repository: row, Archived: *archived, Disabled: *disabled}, nil
	}
	return RepositoryReview{}, ErrUnavailable
}

func (i *Issuer) listCatalog(ctx context.Context, lease *Snapshot) ([]Repository, error) {
	total := -1
	var account string
	rows := []Repository{}
	ids := map[int64]bool{}
	slugs := map[string]bool{}
	for page := 1; page <= catalogPages; page++ {
		q := url.Values{"per_page": {strconv.Itoa(catalogPerPage)}, "page": {strconv.Itoa(page)}}
		res, err := i.catalogGET(ctx, lease, "/installation/repositories", q)
		if err != nil {
			return nil, ErrUnavailable
		}
		m, ok := object(res.body)
		if !ok {
			return nil, ErrUnavailable
		}
		var count *int
		var repos []json.RawMessage
		if json.Unmarshal(m["total_count"], &count) != nil || count == nil ||
			*count < 0 || *count > catalogPages*catalogPerPage ||
			json.Unmarshal(m["repositories"], &repos) != nil || repos == nil {
			return nil, ErrUnavailable
		}
		if total < 0 {
			total = *count
		}
		if *count != total || len(repos) != min(catalogPerPage, total-len(rows)) ||
			!catalogPageLinks(res.links, page, total) {
			return nil, ErrUnavailable
		}
		for _, raw := range repos {
			m, ok := object(raw)
			if !ok {
				return nil, ErrUnavailable
			}
			row, ok := decodeRepository(m, i.binding.OwnerID)
			slug := strings.ToLower(row.Owner + "/" + row.Name)
			if !ok || ids[row.ID] || slugs[slug] || account != "" && account != row.Owner {
				return nil, ErrUnavailable
			}
			account = row.Owner
			ids[row.ID] = true
			slugs[slug] = true
			rows = append(rows, row)
		}
		if !lease.current(ctx, i.now()) {
			return nil, ErrUnavailable
		}
		if len(rows) == total {
			return rows, nil
		}
	}
	return nil, ErrUnavailable
}

// Validate GitHub's documented Link shape only as corroborating pagination
// evidence. No URL from Link becomes a request, even if it is perfectly valid.
func catalogPageLinks(headers []string, page, total int) bool {
	if total < 0 || total > catalogPages*catalogPerPage || page < 1 {
		return false
	}
	last := max(1, (total+catalogPerPage-1)/catalogPerPage)
	if page > last {
		return false
	}
	seen := map[string]bool{}
	size := 0
	for _, line := range headers {
		size += len(line)
		if len(line) == 0 || size > maxCatalogLinkBytes {
			return false
		}
		for _, item := range strings.Split(line, ",") {
			href, parameter, ok := strings.Cut(strings.TrimSpace(item), ">")
			if !ok || !strings.HasPrefix(href, "<") {
				return false
			}
			parameter, ok = strings.CutPrefix(strings.TrimSpace(parameter), ";")
			if !ok {
				return false
			}
			rel, ok := strings.CutPrefix(strings.TrimSpace(parameter), `rel="`)
			if !ok || !strings.HasSuffix(rel, `"`) {
				return false
			}
			rel = strings.TrimSuffix(rel, `"`)
			if seen[rel] {
				return false
			}
			seen[rel] = true
			u, err := url.Parse(href[1:])
			if err != nil || !catalogReadURL(u) || u.Path != "/installation/repositories" {
				return false
			}
			n, _ := strconv.Atoi(u.Query().Get("page")) // already checked by catalogReadURL
			switch rel {
			case "next":
				if page >= last || n != page+1 {
					return false
				}
			case "prev":
				if page <= 1 || n != page-1 {
					return false
				}
			case "first":
				if n != 1 {
					return false
				}
			case "last":
				if n != last {
					return false
				}
			default:
				return false
			}
		}
	}
	// Missing links are only acceptable when body bounds say we're done.
	return seen["next"] == (page < last)
}

func decodeRepository(m fields, ownerID int64) (Repository, bool) {
	var row Repository
	var full string
	if json.Unmarshal(m["id"], &row.ID) != nil || row.ID <= 0 ||
		json.Unmarshal(m["name"], &row.Name) != nil || !validCatalogSegment(row.Name, false) ||
		json.Unmarshal(m["full_name"], &full) != nil {
		return Repository{}, false
	}
	owner, ok := object(m["owner"])
	if !ok || !numericID(owner["id"], ownerID) ||
		json.Unmarshal(owner["login"], &row.Owner) != nil || !validCatalogSegment(row.Owner, true) ||
		full != row.Owner+"/"+row.Name {
		return Repository{}, false
	}
	row.OwnerID = ownerID
	return row, true
}

// The package owns fresh requests and the no-redirect client. It never gives
// a request (or its bearer) to an external caller.
func (i *Issuer) catalogGET(ctx context.Context, lease *Snapshot, path string, q url.Values) (apiResponse, error) {
	if lease == nil || lease.binding != i.binding || !lease.current(ctx, i.now()) {
		return apiResponse{}, ErrUnavailable
	}
	u := url.URL{Scheme: "https", Host: officialHost, Path: path, RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return apiResponse{}, ErrUnavailable
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if lease.authorizeCatalogRead(req) != nil {
		return apiResponse{}, ErrUnavailable
	}
	result, err := i.readResponse(req, http.StatusOK)
	// readResponse fully consumed/closed the body. Drop our header copy.
	req.Header.Del("Authorization")
	if err != nil || !lease.current(ctx, i.now()) {
		return apiResponse{}, ErrUnavailable
	}
	return result, nil
}
