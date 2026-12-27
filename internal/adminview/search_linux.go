package adminview

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const searchPath = "/admin/api/v1/search"

type SearchQuery struct {
	Text     string `json:"q"`
	Kind     string `json:"kind"`
	Offset   int    `json:"offset"`
	Snapshot string `json:"snapshot"`
}
type searchRow struct {
	Kind    string     `json:"kind"`
	ID      string     `json:"id"`
	Detail  string     `json:"detail"`
	Target  string     `json:"target,omitempty"`
	Job     *attemptID `json:"job,omitempty"`
	Request string     `json:"request,omitempty"`
	rank    int
}
type SearchPage struct {
	Rows       []searchRow `json:"rows"`
	Missing    []string    `json:"unavailable,omitempty"`
	Site       string      `json:"site"`
	Generation uint64      `json:"generation"`
	Revision   string      `json:"revision"`
	At         time.Time   `json:"observed_at"`
	Until      time.Time   `json:"valid_until"`
	Snapshot   string      `json:"snapshot"`
	Total      int         `json:"total"`
}

func (h *Handler) serveSearch(w http.ResponseWriter, r *http.Request) {
	h.serveReport(w, r, func(ctx context.Context) (any, error) {
		p, e := reportParams(r, "q", "kind", "offset", "snapshot")
		if e != nil {
			return nil, e
		}
		offset := 0
		if p.Has("offset") {
			offset, e = strconv.Atoi(p.Get("offset"))
			if e != nil {
				return nil, admission.ErrOutstandingQuery
			}
		}
		return h.Search(ctx, SearchQuery{p.Get("q"), p.Get("kind"), offset, p.Get("snapshot")}, nil)
	})
}
func (h *Handler) Search(ctx context.Context, q SearchQuery, team *admission.TeamView) (SearchPage, error) {
	var out SearchPage
	kinds := []string{"", "job", "host", "repository", "workflow", "group", "policy", "incident", "charge", "pool", "request", "command"}
	if h.features == nil || !utf8.ValidString(q.Text) || len(q.Text) > 128 || strings.IndexFunc(q.Text, unicode.IsControl) >= 0 || !slices.Contains(kinds, q.Kind) || q.Offset < 0 || q.Offset%20 != 0 || q.Offset > 25000 || q.Offset > 0 && len(q.Snapshot) != 64 {
		return out, admission.ErrOutstandingQuery
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	term := strings.ToLower(strings.TrimSpace(q.Text))
	if kind, suffix, ok := strings.Cut(term, ":"); ok && kind != "" && slices.Contains(kinds, kind) {
		if q.Kind != "" && q.Kind != kind {
			return out, admission.ErrOutstandingQuery
		}
		q.Kind, term = kind, strings.TrimSpace(suffix)
	}
	a, auth, e := h.store.LookupTier1Activation(ctx)
	if e != nil || auth.Status != "active" {
		return out, ErrConfiguration
	}
	out.At = time.Now().UTC()
	out.Until = out.At.Add(15 * time.Second)
	out.Generation = auth.Generation
	out.Site = newCatalogue(a.Spec.LineageID, "", auth.Generation, out.At).Site
	out.Rows = []searchRow{}
	seen := map[string]bool{}
	missing := func(name string) {
		if !slices.Contains(out.Missing, name) {
			out.Missing = append(out.Missing, name)
		}
	}
	add := func(r searchRow) {
		if q.Kind != "" && r.Kind != q.Kind || r.ID == "" {
			return
		}
		id := strings.ToLower(r.ID)
		switch {
		case id == term:
			r.rank = 0
		case strings.HasPrefix(id, term):
			r.rank = 1
		case strings.Contains(id, term):
			r.rank = 2
		case strings.Contains(strings.ToLower(r.Detail), term):
			r.rank = 3
		default:
			return
		}
		key := r.Kind + "\x00" + r.ID + "\x00" + r.Detail
		if seen[key] {
			return
		}
		seen[key] = true
		if len(out.Rows) >= 25000 {
			missing("result limit")
			return
		}
		out.Rows = append(out.Rows, r)
	}
	item := func(kind, id, detail, target string) {
		add(searchRow{Kind: kind, ID: id, Detail: detail, Target: target})
	}
	cmd := func(target, description string) { item("command", target, description, target) }
	jobSeen := map[attemptID]bool{}
	job := func(k attemptID, status string) {
		if jobSeen[k] {
			return
		}
		jobSeen[k] = true
		detail := fmt.Sprintf("%s · repository %s · workflow %s · run %s · attempt %s · %s", k.Source, k.Repo, k.Workflow, k.Run, k.Attempt, status)
		add(searchRow{Kind: "job", ID: k.Job, Detail: detail, Job: &k})
		item("workflow", k.Workflow, k.Source+" · repository "+k.Repo, "")
	}
	// Project delegated objects directly from the authorized view. Do not
	// create a fleet-wide result list and filter it after sorting.
	principal := "fleet"
	if team != nil {
		if team.Generation != auth.Generation || team.Expires <= out.At.Unix() {
			return out, ErrConfiguration
		}
		principal = catalogueHash([]any{team.Role, team.Scope, team.Revision, team.Expires})
		if expiry := time.Unix(team.Expires, 0); expiry.Before(out.Until) {
			out.Until = expiry
		}
		out.Revision = ciInt(team.PolicyRevision)
		kind, id, _ := strings.Cut(team.Scope, "/")
		item(kind, id, fmt.Sprintf("%d charged slots · %s", team.Total.Runners, team.Role), "")
		for _, p := range team.Pools {
			item("pool", p.Pool, fmt.Sprintf("%d charged slots · %d held", p.Charged.Runners, p.Held), "")
			for _, wf := range p.Workflows {
				item("workflow", wf, "approved pool "+p.Pool, "")
			}
		}
		for _, r := range team.Requests {
			item("request", r.ID, r.Kind+" · "+r.State+" · "+r.Scope, "request-"+r.ID)
		}
		if team.Role == "repository_admin" || team.Role == "server_operator" {
			cmd("request-inbox", "Review requests")
		}
		if team.Role == "repository_admin" || team.Role == "developer" {
			jobs, e := h.Waiting(team.Scope)
			if e != nil {
				missing("waiting jobs")
			} else {
				if jobs.Until.Before(out.Until) {
					out.Until = jobs.Until
				}
				for _, k := range jobs.Keys {
					job(k, "queued")
				}
				if jobs.Limited {
					missing("older jobs")
				}
			}
		}
	} else {
		v, e := h.store.ReadForecastLedger(ctx)
		if e != nil || v.Scopes.Generation != auth.Generation {
			return out, ErrConfiguration
		}
		out.Revision = ciInt(v.Policy.Revision)
		for id, h := range v.Config.Hosts {
			label := ""
			if h.Metadata != nil {
				label = h.Metadata.Label
			}
			item("host", id, fmt.Sprintf("%s · %s · %d slots · %d mCPU · %d MiB", label, h.Mode, h.Budget.Runners, h.Budget.CPU, h.Budget.RAM), "fleet-inventory")
		}
		for _, g := range v.Policy.Groups {
			item("group", g.ID, fmt.Sprintf("%s · %d slots · %d hosts", g.Name, g.Limit.Runners, len(g.Hosts)), "broker-policy")
		}
		for _, repo := range v.Policy.Repositories {
			item("repository", repo.ID, fmt.Sprintf("cap %d · %d pools · weight %d", repo.MaxRunners, len(repo.Pools), repo.Weight), "broker-policy")
		}
		for _, s := range v.Scopes.Scopes {
			item("pool", s.PoolID, s.SizeProfile+" · "+s.Host+" · "+s.RepositoryID+" · "+s.Status, "broker-policy")
		}
		if versions, e := h.store.SearchReviewedPolicies(ctx); e == nil {
			if len(versions) > 500 {
				missing("older policies")
				versions = versions[:500]
			}
			for _, v := range versions {
				item("policy", v.Review, "reviewed · "+v.At+" · operation "+v.Operation, "broker-policy")
			}
		} else {
			missing("reviewed policies")
		}
		item("policy", out.Revision, "current broker revision · "+catalogueHash(v.Policy), "broker-policy")
		for _, c := range v.Charges {
			r := searchRow{Kind: "charge", ID: c.ID, Target: "outstanding", Detail: fmt.Sprintf("%s · %s · %s · %s · %d slots · %d mCPU", c.Kind, c.Condition, c.Host, c.Pool, c.Size.Runners, c.Size.CPU)}
			if c.Lane != nil {
				r.Request = c.Lane.RequestKey
				r.Detail += " · " + r.Request + " · " + c.Lane.Original + " · " + c.Lane.StockRequest
			}
			add(r)
		}
		cmd("broker-policy", "Review repository policy")
		cmd("outstanding", "Review original charges")
		cmd("readiness", "Review operating readiness")
		cmd("workers", "Review background workers")
		if h.incidents == nil {
			missing("incidents")
		} else if report := h.incidents.Report(); report.Unavailable {
			missing("incidents")
		} else {
			if report.Omitted != 0 || report.AuditGap != nil {
				missing("incident history")
			}
			for _, r := range report.Rows {
				if r.Workload != nil && r.Workload.Synthetic {
					continue
				}
				item("incident", strconv.FormatUint(r.ID, 10), r.Rule+" · "+r.Scope+" · "+r.Severity+" · "+r.Last.UTC().Format(time.RFC3339), "incidents")
			}
			cmd("incidents", "Review incidents")
		}
		if feed, ok := h.reportTiming(out.At); ok {
			if until := feed.At.Add(ciDisplayLifetime); until.Before(out.Until) {
				out.Until = until
			}
			if feed.Coverage == "bounded_partial" || feed.Recorded.Limited {
				missing("job history")
			}
			for _, a := range feed.View.Attempts {
				if ctx.Err() != nil {
					return out, ctx.Err()
				}
				if h.jobRepository != nil {
					if id := h.jobRepository(a.Source, a.RepoID); id != "" {
						item("repository", a.RepoID, a.Source+" · "+id, "broker-policy")
					}
				}
				for _, j := range a.Jobs {
					job(attemptID{a.Source, a.RepoID, a.Workflow, a.Run, a.Attempt, j.ID}, j.Status)
				}
			}
			if feed.Recorded.Expires.After(out.At) {
				for _, j := range feed.Recorded.Jobs {
					job(recordedID(j), "recorded")
				}
			}
		} else {
			missing("jobs and workflows")
		}
		if !h.store.ForecastCurrent(ctx, v.Head) {
			return out, admission.ErrOutstandingChanged
		}
	}
	slices.SortFunc(out.Rows, func(a, b searchRow) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		return strings.Compare(a.Detail, b.Detail)
	})
	out.Total = len(out.Rows)
	out.Snapshot = catalogueHash([]any{"search/v1", out.Site, out.Generation, principal, out.Revision, q.Kind, term, out.Rows, out.Missing})
	if q.Offset > out.Total || q.Snapshot != "" && q.Snapshot != out.Snapshot {
		return SearchPage{}, admission.ErrOutstandingChanged
	}
	out.Rows = out.Rows[q.Offset:min(q.Offset+20, out.Total)]
	if ctx.Err() != nil || !time.Now().Before(out.Until) {
		return SearchPage{}, ErrConfiguration
	}
	return out, nil
}
