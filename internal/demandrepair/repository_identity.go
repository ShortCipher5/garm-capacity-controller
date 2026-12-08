package demandrepair

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

// RepositoryIdentity is a successful authenticated GitHub repository metadata
// observation. It does not attest GARM registration, app write scope or routing.
type RepositoryIdentity struct {
	ID, OwnerID                 int64
	Host, Owner, Name, SourceID string
	ObservedAt                  time.Time
}

// ObserveRepositoryIdentity reads only the already approved immutable pin and
// slug. The locator is from local frozen configuration, never an HTTP parameter.
func (s *CIHealthSource) ObserveRepositoryIdentity(ctx context.Context, locator string) (RepositoryIdentity, error) {
	return s.ObserveRepositoryIdentityBeforeSource(ctx, locator, nil)
}

// ObserveRepositoryIdentityBeforeSource permits a trusted local caller to
// decline this fixed GET before token resolution or at its transport boundary.
func (s *CIHealthSource) ObserveRepositoryIdentityBeforeSource(ctx context.Context, locator string, beforeSource func() bool) (RepositoryIdentity, error) {
	r, ok := s.enrolled(ctx, locator)
	if !ok {
		return RepositoryIdentity{}, ErrObservation
	}
	const maxRepositoryMetadata = 128 << 10
	const budget = 5 * time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	at := time.Now().UTC()
	var ownerID int64
	err := s.client.readGETBeforeSource(ctx, ciRoot(r), url.Values{}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return ErrObservation
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, maxRepositoryMetadata+1))
		if err != nil || len(raw) > maxRepositoryMetadata {
			return ErrObservation
		}
		var row, account map[string]json.RawMessage
		var id int64
		var full, name, login string
		if ciObject(raw, &row) != nil || json.Unmarshal(row["id"], &id) != nil || id != r.GitHubID ||
			json.Unmarshal(row["full_name"], &full) != nil || full != r.Owner+"/"+r.Name ||
			json.Unmarshal(row["name"], &name) != nil || name != r.Name ||
			ciObject(row["owner"], &account) != nil ||
			json.Unmarshal(account["id"], &ownerID) != nil || ownerID <= 0 ||
			json.Unmarshal(account["login"], &login) != nil || login != r.Owner {
			return ErrObservation
		}
		return nil
	}, beforeSource)
	if err != nil || ctx.Err() != nil {
		return RepositoryIdentity{}, ErrObservation
	}
	return RepositoryIdentity{ID: r.GitHubID, OwnerID: ownerID, Host: r.Host, Owner: r.Owner, Name: r.Name, SourceID: s.SourceID(), ObservedAt: at}, nil
}
