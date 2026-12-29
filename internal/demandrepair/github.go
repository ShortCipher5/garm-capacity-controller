package demandrepair

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CredentialResolver resolves an operator-provided reference, never job/browser data.
// This package does not implement secret storage, token minting or new permissions.
type CredentialResolver func(context.Context, string) (string, error)
type GitHubClient struct {
	base, ref string
	resolve   CredentialResolver
	scope     map[string]Repository
	http      *http.Client
	ciRate    *ciRateGate // nil for the ordinary demand observer
}

var segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// NewGitHub permits one exact HTTPS API origin/path and an explicit repository
// allowlist. No proxy, redirects, caller-supplied URLs or write methods are used.
func NewGitHub(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, repos []Repository) (*GitHubClient, error) {
	u, e := url.Parse(endpoint)
	if authority == "" || len(authority) > 253 || strings.ToLower(authority) != authority || strings.ContainsAny(authority, "/\\:@?# \r\n\x00") || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/api/v3") || u.RawPath != "" || ref == "" || len(ref) > 256 || resolve == nil || trust == nil || trust.RootCAs == nil || trust.InsecureSkipVerify || len(repos) == 0 || len(repos) > 100 {
		return nil, ErrObservation
	}
	t := trust.Clone()
	t.RootCAs = trust.RootCAs.Clone()
	if t.ServerName != "" && t.ServerName != u.Hostname() {
		return nil, ErrObservation
	}
	t.ServerName = u.Hostname()
	if t.MinVersion < tls.VersionTLS12 {
		t.MinVersion = tls.VersionTLS12
	}
	if t.MaxVersion != 0 && t.MaxVersion < t.MinVersion {
		return nil, ErrObservation
	}
	c := &GitHubClient{base: u.String(), ref: ref, resolve: resolve, scope: map[string]Repository{}, http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: nil, TLSClientConfig: t, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 1 << 20}}}
	seen := map[string]bool{}
	for _, r := range repos {
		identity := strings.ToLower(r.Host + "/" + r.Owner + "/" + r.Name)
		if r.GarmID == "" || r.Host != authority || !segment.MatchString(r.Owner) || !segment.MatchString(r.Name) || seen[identity] {
			return nil, ErrObservation
		}
		if _, ok := c.scope[r.GarmID]; ok {
			return nil, ErrObservation
		}
		seen[identity] = true
		c.scope[r.GarmID] = r
	}
	return c, nil
}

// NewCIHealthGitHub constructs a dedicated CI-only reader over the same
// authenticated GET transport. Its local rate-limit gate is not shared with
// the ordinary demand observer or with other transports using the credential.
func NewCIHealthGitHub(endpoint, authority, ref string, resolve CredentialResolver, trust *tls.Config, repos []Repository) (*GitHubClient, error) {
	c, err := NewGitHub(endpoint, authority, ref, resolve, trust, repos)
	if err != nil {
		return nil, err
	}
	c.ciRate = &ciRateGate{clock: time.Now}
	return c, nil
}

func (c *GitHubClient) Close() {
	if c != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *GitHubClient) get(ctx context.Context, path string, q url.Values, out any) error {
	return c.getBeforeSource(ctx, path, q, out, nil)
}

func (c *GitHubClient) getBeforeSource(ctx context.Context, path string, q url.Values, out any, beforeSource func() bool) error {
	return c.readGETBeforeSource(ctx, path, q, func(res *http.Response) error {
		if res.StatusCode != http.StatusOK {
			return ErrObservation
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
		if err != nil || len(data) > 4<<20 || json.Unmarshal(data, out) != nil || ctx.Err() != nil {
			return ErrObservation
		}
		return nil
	}, beforeSource)
}

// readGET is the bounded credential-bearing API transport. The path is
// assembled by a fixed internal caller, never a Location or caller URL.
// The configured client never follows redirects. Keep the CI rate directive
// gate held until the callback finishes reading the authenticated response.
func (c *GitHubClient) readGET(ctx context.Context, path string, q url.Values, read func(*http.Response) error) error {
	return c.readGETBeforeSource(ctx, path, q, read, nil)
}

func (c *GitHubClient) readGETBeforeSource(ctx context.Context, path string, q url.Values, read func(*http.Response) error, beforeSource func() bool) error {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return ErrObservation
	}
	if gate := c.ciRate; gate != nil {
		// Only one dedicated request can be in flight. In particular a
		// concurrent call cannot resolve credentials before the first
		// response has had a chance to record its rate-limit directives.
		if ctx == nil || ctx.Err() != nil || !gate.begin() {
			return ErrObservation
		}
		defer gate.mu.Unlock()
	}
	if beforeSource != nil && !beforeSource() {
		return ErrObservation
	}
	token, e := c.resolve(ctx, c.ref)
	if e != nil || token == "" || len(token) > 16384 || strings.ContainsAny(token, "\r\n") {
		return ErrObservation
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if e != nil {
		return ErrObservation
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	if c.ciRate != nil && (ctx.Err() != nil || !c.ciRate.permitted()) {
		return ErrObservation
	}
	if beforeSource != nil && !beforeSource() {
		return ErrObservation
	}
	res, e := c.http.Do(req)
	if e != nil {
		return ErrObservation
	}
	defer res.Body.Close()
	if c.ciRate != nil && c.ciRate.observe(res.StatusCode, res.Header) {
		return ErrObservation
	}
	// Ordinary demand-reader behavior is unchanged, including no retry.
	if res.Header.Get("Retry-After") != "" || res.Header.Get("X-RateLimit-Remaining") == "0" || ctx.Err() != nil {
		return ErrObservation
	}
	return read(res)
}

// Read enumerates recent runs plus every supported active run status regardless
// of creation age, then all-attempt job pages. Search ceilings and non-atomic
// status transitions still prevent an authoritative completeness claim.
func (c *GitHubClient) Read(ctx context.Context, repo Repository, from, to time.Time) ([]Job, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || from.IsZero() || !from.Before(to) || to.After(time.Now()) {
		return nil, ErrObservation
	}
	if mapped, ok := c.scope[repo.GarmID]; !ok || mapped != repo {
		return nil, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	root := "/repos/" + repo.Owner + "/" + repo.Name
	runs := []int64{}
	seenRuns := map[int64]bool{}
	// Recent history catches terminal transitions; status scans recover active
	// jobs in old runs, including re-runs older than the polling window.
	for _, status := range []string{"", "queued", "in_progress", "requested", "waiting", "pending"} {
		found, e := c.runIDs(ctx, root, repo, status, from, to)
		if e != nil {
			return nil, e
		}
		for _, id := range found {
			if !seenRuns[id] {
				if len(runs) >= 999 {
					return nil, ErrObservation
				}
				seenRuns[id] = true
				runs = append(runs, id)
			}
		}
	}
	result := []Job{}
	seenJobs := map[int64]bool{}
	requests := 0
	for _, run := range runs {
		count := 0
		totalJobs := -1
		for page := 1; page <= 100; page++ {
			requests++
			if requests > 1000 {
				return nil, ErrObservation
			}
			var response struct {
				Total *int `json:"total_count"`
				Jobs  []struct {
					ID     int64    `json:"id"`
					RunID  int64    `json:"run_id"`
					Status string   `json:"status"`
					Labels []string `json:"labels"`
				} `json:"jobs"`
			}
			q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}, "filter": {"all"}}
			if c.get(ctx, root+"/actions/runs/"+strconv.FormatInt(run, 10)+"/jobs", q, &response) != nil || response.Total == nil || response.Jobs == nil || *response.Total < 0 || *response.Total > 10000 || (totalJobs >= 0 && totalJobs != *response.Total) || len(response.Jobs) > 100 {
				return nil, ErrObservation
			}
			totalJobs = *response.Total
			for _, j := range response.Jobs {
				job := Job{ID: j.ID, Status: j.Status, Labels: j.Labels}
				if j.RunID != run || seenJobs[j.ID] || !validJob(job) || len(result) >= 10000 {
					return nil, ErrObservation
				}
				seenJobs[j.ID] = true
				result = append(result, job)
				count++
			}
			if count > totalJobs {
				return nil, ErrObservation
			}
			if count == totalJobs {
				break
			}
			if len(response.Jobs) != 100 {
				return nil, ErrObservation
			}
		}
		if count != totalJobs {
			return nil, ErrObservation
		}
	}
	return result, nil
}

// lookupJob reads one explicitly scoped job by ID. It is observation only and
// does not prove runner completion, capacity release, or job-list completeness.
func (c *GitHubClient) lookupJob(ctx context.Context, repo Repository, id int64) (Job, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || id <= 0 {
		return Job{}, ErrObservation
	}
	if mapped, ok := c.scope[repo.GarmID]; !ok || mapped != repo {
		return Job{}, ErrObservation
	}
	var result struct {
		ID     int64    `json:"id"`
		RunID  int64    `json:"run_id"`
		Status string   `json:"status"`
		Labels []string `json:"labels"`
	}
	path := "/repos/" + repo.Owner + "/" + repo.Name + "/actions/jobs/" + strconv.FormatInt(id, 10)
	if c.get(ctx, path, url.Values{}, &result) != nil {
		return Job{}, ErrObservation
	}
	job := Job{ID: result.ID, Status: result.Status, Labels: result.Labels}
	if result.ID != id || result.RunID <= 0 || result.Labels == nil || !validJob(job) {
		return Job{}, ErrObservation
	}
	return canonical(job), nil
}

// WorkflowDefinitionID resolves the authoritative numeric workflow
// definition ID for one queued job: the job is read in its mapped approved
// repository (the client rejects any repo outside its configured scope),
// the job's parent run is followed in that same repository, and the run's
// workflow_id is returned. A job id is never treated as a definition id.
// Missing, mismatched, unauthorized or unavailable metadata is an error so
// callers hold without staging.
func (c *GitHubClient) WorkflowDefinitionID(ctx context.Context, garmRepoID string, jobID int64) (int64, error) {
	return c.workflowDefinitionID(ctx, garmRepoID, jobID, 0)
}

// QueuedWorkflowDefinitionID verifies the repository's immutable GitHub ID
// and the queued job before it can reserve capacity. A transitioned job no
// longer contributes to demand, even if GARM has not processed its webhook.
func (c *GitHubClient) QueuedWorkflowDefinitionID(ctx context.Context, garmRepoID string, jobID, repositoryNumericID int64) (int64, error) {
	if repositoryNumericID <= 0 {
		return 0, ErrObservation
	}
	return c.workflowDefinitionID(ctx, garmRepoID, jobID, repositoryNumericID)
}

type runObservationKey struct{}
type observedRun struct {
	client          *GitHubClient
	scope           string
	repository, run int64
}

// WithQueuedRunObservation scopes parent-run lookups to a single bounded
// queue observation. Never share a result across clients or observations.
// Every job is still read independently to check identity and queue status.
func WithQueuedRunObservation(ctx context.Context) context.Context {
	return context.WithValue(ctx, runObservationKey{}, new(sync.Map))
}

func (c *GitHubClient) workflowDefinitionID(ctx context.Context, garmRepoID string, jobID, expectedRepository int64) (int64, error) {
	repo, ok := c.scope[garmRepoID]
	if !ok || jobID <= 0 {
		return 0, ErrObservation
	}
	var job struct {
		ID     int64    `json:"id"`
		RunID  int64    `json:"run_id"`
		Status string   `json:"status"`
		Labels []string `json:"labels"`
	}
	jobPath := "/repos/" + repo.Owner + "/" + repo.Name + "/actions/jobs/" + strconv.FormatInt(jobID, 10)
	if c.get(ctx, jobPath, url.Values{}, &job) != nil || job.ID != jobID || job.RunID <= 0 || job.Labels == nil {
		return 0, ErrObservation
	}
	if expectedRepository > 0 && job.Status != "queued" {
		return 0, nil
	}
	cache, _ := ctx.Value(runObservationKey{}).(*sync.Map)
	key := observedRun{c, garmRepoID, expectedRepository, job.RunID}
	if cache != nil && expectedRepository > 0 {
		if workflow, ok := cache.Load(key); ok {
			return workflow.(int64), nil
		}
	}
	var run struct {
		ID         int64 `json:"id"`
		WorkflowID int64 `json:"workflow_id"`
		Repository struct {
			ID int64 `json:"id"`
		} `json:"repository"`
	}
	path := "/repos/" + repo.Owner + "/" + repo.Name + "/actions/runs/" + strconv.FormatInt(job.RunID, 10)
	if c.get(ctx, path, url.Values{}, &run) != nil {
		return 0, ErrObservation
	}
	if run.ID != job.RunID || run.WorkflowID <= 0 || expectedRepository > 0 && run.Repository.ID != expectedRepository {
		return 0, ErrObservation
	}
	if cache != nil && expectedRepository > 0 {
		cache.Store(key, run.WorkflowID)
	}
	return run.WorkflowID, nil
}

// ObserveGitHub joins a bounded live-capable read transport to the conservative
// reconciliation adapter. It does not persist checkpoints or establish coverage
// outside the run-created interval. No runtime caller enables it in this PR.
func ObserveGitHub(ctx context.Context, c *GitHubClient, repos []Repository, baseline []Baseline, from, to time.Time) (Result, error) {
	if ctx == nil || c == nil || len(repos) == 0 || len(repos) > 100 {
		return Result{}, ErrObservation
	}
	started := time.Now().UTC()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	snapshot := collectedJobs{}
	count := 0
	for _, repo := range repos {
		if _, exists := snapshot[repo.GarmID]; exists {
			return Result{}, ErrObservation
		}
		jobs, e := c.Read(ctx, repo, from, to)
		if e != nil {
			return Result{}, ErrObservation
		}
		count += len(jobs)
		if count > 10000 {
			return Result{}, ErrObservation
		}
		snapshot[repo.GarmID] = jobs
	}
	result, e := Observe(ctx, snapshot, repos, baseline, from, to)
	if e != nil {
		return Result{}, e
	}
	result.StartedAt = started
	return result, nil
}

type collectedJobs map[string][]Job

func (s collectedJobs) ListJobs(_ context.Context, r Repository, _, _ time.Time, cursor string) (Page, error) {
	jobs, ok := s[r.GarmID]
	if !ok {
		return Page{}, ErrObservation
	}
	offset := 0
	if cursor != "" {
		n, e := strconv.Atoi(cursor)
		if e != nil || n < 0 || n > len(jobs) {
			return Page{}, ErrObservation
		}
		offset = n
	}
	end := offset + 100
	if end > len(jobs) {
		end = len(jobs)
	}
	p := Page{Jobs: jobs[offset:end], Terminal: end == len(jobs)}
	if !p.Terminal {
		p.Next = strconv.Itoa(end)
	}
	return p, nil
}

func (c *GitHubClient) runIDs(ctx context.Context, root string, repo Repository, status string, from, to time.Time) ([]int64, error) {
	ids := []int64{}
	seen := map[int64]bool{}
	total := -1
	for page := 1; page <= 10; page++ {
		var response struct {
			Total *int `json:"total_count"`
			Runs  []struct {
				ID         int64 `json:"id"`
				Repository struct {
					FullName string `json:"full_name"`
				} `json:"repository"`
			} `json:"workflow_runs"`
		}
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if status == "" {
			q.Set("created", from.UTC().Format(time.RFC3339)+".."+to.UTC().Format(time.RFC3339))
		} else {
			q.Set("status", status)
		}
		if c.get(ctx, root+"/actions/runs", q, &response) != nil || response.Total == nil || response.Runs == nil || *response.Total < 0 || *response.Total >= 1000 || (total >= 0 && total != *response.Total) || len(response.Runs) > 100 {
			return nil, ErrObservation
		}
		total = *response.Total
		for _, r := range response.Runs {
			if r.ID <= 0 || seen[r.ID] || !strings.EqualFold(r.Repository.FullName, repo.Owner+"/"+repo.Name) {
				return nil, ErrObservation
			}
			seen[r.ID] = true
			ids = append(ids, r.ID)
		}
		if len(ids) > total {
			return nil, ErrObservation
		}
		if len(ids) == total {
			break
		}
		if len(response.Runs) != 100 {
			return nil, ErrObservation
		}
	}
	if len(ids) != total {
		return nil, ErrObservation
	}
	return ids, nil
}
