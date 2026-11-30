package demandrepair

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CIReferencedWorkflow is a reusable workflow reported *for the attempt*.
// Path includes the requested @selector. SHA is the remote resolved revision,
// not a digest of the workflow file. Ref can be absent for a pinned selector.
type CIReferencedWorkflow struct {
	Path string `json:"path"`
	SHA  string `json:"sha"`
	Ref  string `json:"ref"`
}

func (w *CIReferencedWorkflow) UnmarshalJSON(raw []byte) error {
	type plain CIReferencedWorkflow
	return ciObject(raw, (*plain)(w), "path", "sha", "ref")
}

// CIJobCheckLink is a numeric job positively reported on the exact jobs route.
// CheckRunID is zero if the optional API link was absent. We never follow it.
type CIJobCheckLink struct{ JobID, CheckRunID int64 }

// CIAttemptDefinitionInputs are separate read-only observations. A supplied,
// empty ReferencedWorkflows list is different from an omitted list. Neither
// establishes which workflow, job definition or matrix generated any one job.
// These fields are not proof of a complete/stable cohort or measured execution.
type CIAttemptDefinitionInputs struct {
	SourceID                                 string
	RepositoryID, WorkflowID, RunID, Attempt int64
	ReportedWorkflowPath                     string
	ReferencesReported                       bool
	ReferencedWorkflows                      []CIReferencedWorkflow
	Jobs                                     []CIJobCheckLink
	ObservedAt                               time.Time
	workflowJobSeal                          *ciWorkflowDefinitionSeal
}

const ciMaxDefinitionJobs = 256
const ciMaxDefinitionRefs = 64

type ciAttemptDefinitionProjection struct {
	ok, reported bool
	path         string
	refs         []CIReferencedWorkflow
}

func ciWorkflowFilename(s string) bool {
	if len(s) > 255 || (!strings.HasSuffix(s, ".yml") && !strings.HasSuffix(s, ".yaml")) || strings.HasPrefix(s, ".") {
		return false
	}
	return ciSafeRefPart(s)
}
func ciSafeRefPart(s string) bool {
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ".lock") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}
func ciSafeRef(s string) bool {
	if len(s) == 0 || len(s) > 255 {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if !ciSafeRefPart(p) || strings.HasPrefix(p, ".") {
			return false
		}
	}
	return true
}
func ciSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func ciValidReference(w CIReferencedWorkflow) bool {
	path, selector, ok := strings.Cut(w.Path, "@")
	p := strings.Split(path, "/")
	if !ok || len(p) != 5 || !segment.MatchString(p[0]) || !segment.MatchString(p[1]) || p[2] != ".github" || p[3] != "workflows" || !ciWorkflowFilename(p[4]) || !ciSafeRef(selector) || !ciSHA(w.SHA) || w.SHA == strings.Repeat("0", 40) {
		return false
	}
	// A pinned selector must agree with the resolved SHA. Where both a
	// selector and a full ref are reported, reject semantic disagreement.
	if ciSHA(selector) {
		return selector == w.SHA && (w.Ref == "" || ciSafeRef(w.Ref))
	}
	if w.Ref == "" {
		return true
	}
	return ciSafeRef(w.Ref) && (w.Ref == selector || w.Ref == "refs/heads/"+selector || w.Ref == "refs/tags/"+selector)
}
func ciValidRunPath(path string) bool {
	file, selector, hasSelector := strings.Cut(path, "@")
	name, ok := strings.CutPrefix(file, ".github/workflows/")
	return ok && ciWorkflowFilename(name) && (!hasSelector || ciSafeRef(selector))
}

func ciProjectDefinition(rawPath, rawRefs json.RawMessage) ciAttemptDefinitionProjection {
	p := ciAttemptDefinitionProjection{ok: true}
	if len(rawPath) > 0 && !bytes.Equal(rawPath, []byte("null")) {
		if len(rawPath) > 1024 || json.Unmarshal(rawPath, &p.path) != nil || !ciValidRunPath(p.path) {
			return ciAttemptDefinitionProjection{}
		}
	}
	if len(rawRefs) == 0 || bytes.Equal(rawRefs, []byte("null")) {
		return p
	}
	if len(rawRefs) > 64<<10 || json.Unmarshal(rawRefs, &p.refs) != nil || len(p.refs) > ciMaxDefinitionRefs {
		return ciAttemptDefinitionProjection{}
	}
	p.reported = true
	sort.Slice(p.refs, func(i, j int) bool { return p.refs[i].Path < p.refs[j].Path })
	for i, w := range p.refs {
		if !ciValidReference(w) || (i > 0 && p.refs[i-1].Path == w.Path) {
			return ciAttemptDefinitionProjection{}
		}
	}
	return p
}

type ciCheckJobWire struct {
	ID       int64   `json:"id"`
	RunID    int64   `json:"run_id"`
	Attempt  int64   `json:"run_attempt"`
	CheckURL *string `json:"check_run_url"`
}

func (w *ciCheckJobWire) UnmarshalJSON(raw []byte) error {
	type plain ciCheckJobWire
	return ciObject(raw, (*plain)(w), "check_run_url")
}

type ciCheckPageWire struct {
	Total *int             `json:"total_count"`
	Jobs  []ciCheckJobWire `json:"jobs"`
}

func (w *ciCheckPageWire) UnmarshalJSON(raw []byte) error {
	type plain ciCheckPageWire
	return ciObject(raw, (*plain)(w))
}
func ciCheckID(prefix string, u *string) (int64, bool) {
	if u == nil {
		return 0, true
	}
	tail, ok := strings.CutPrefix(*u, prefix)
	id, err := strconv.ParseInt(tail, 10, 64)
	return id, ok && err == nil && id > 0 && strconv.FormatInt(id, 10) == tail
}

// ReadCIAttemptDefinitionInputs walks only an enrolled, fresh exact attempt's
// jobs twice and rechecks attempt metadata before returning observations. It
// never fetches reusable repositories, check runs, workflow contents or logs;
// it uses the existing Actions-read credential and API version only.
func (s *CIHealthSource) ReadCIAttemptDefinitionInputs(ctx context.Context, a CIAttempt) (CIAttemptDefinitionInputs, error) {
	var none CIAttemptDefinitionInputs
	r, ok := s.enrolled(ctx, a.repository.GarmID)
	before := ciArtifactNow()
	if !ok || a.source != s || a.repository != r || !ciArtifactLease(a, before) {
		return none, ErrObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	initial, err := s.readDefinitionProjection(ctx, r, a.run)
	if err != nil {
		return none, err
	}
	jobs, err := s.readDefinitionJobs(ctx, r, a)
	if err != nil {
		return none, err
	}
	// Stable total_count is not enough: a page can be replaced without
	// changing the count, or a check-run link can appear midway through
	// pagination. Confirm exact membership and links, independent of order.
	confirmed, err := s.readDefinitionJobs(ctx, r, a)
	if err != nil || !slices.Equal(jobs, confirmed) || !ciArtifactLease(a, ciArtifactNow()) {
		return none, ErrObservation
	}
	d, err := s.readDefinitionProjection(ctx, r, a.run)
	tick := ciArtifactNow()
	if err != nil || d.path != initial.path || d.reported != initial.reported || !slices.Equal(d.refs, initial.refs) || !tick.notBefore(before) || !ciArtifactLease(a, tick) || ctx.Err() != nil {
		return none, ErrObservation
	}
	return CIAttemptDefinitionInputs{SourceID: s.id, RepositoryID: r.GitHubID, WorkflowID: a.run.WorkflowID, RunID: a.run.RunID, Attempt: a.run.Attempt, ReportedWorkflowPath: d.path, ReferencesReported: d.reported, ReferencedWorkflows: d.refs, Jobs: jobs, ObservedAt: tick.wall, workflowJobSeal: &ciWorkflowDefinitionSeal{a, tick, d.path, d.reported, slices.Clone(d.refs), slices.Clone(jobs)}}, nil
}

func (s *CIHealthSource) readDefinitionJobs(ctx context.Context, r CIRepository, a CIAttempt) ([]CIJobCheckLink, error) {
	jobs := make([]CIJobCheckLink, 0)
	seen, checks := map[int64]bool{}, map[int64]bool{}
	prev := -1
	root := ciRoot(r)
	for page := 1; ; page++ {
		var wire ciCheckPageWire
		if !ciPage(page) || !ciArtifactLease(a, ciArtifactNow()) || s.client.get(ctx, root+ciAttemptPath(a.run.RunID, a.run.Attempt)+"/jobs", ciPageQuery(page), &wire) != nil || wire.Jobs == nil {
			return nil, ErrObservation
		}
		next, valid := ciNextPage(page, wire.Total, len(wire.Jobs))
		if !valid || *wire.Total > ciMaxDefinitionJobs || (prev >= 0 && prev != *wire.Total) {
			return nil, ErrObservation
		}
		prev = *wire.Total
		for _, j := range wire.Jobs {
			check, valid := ciCheckID(s.client.base+root+"/check-runs/", j.CheckURL)
			if j.ID <= 0 || j.RunID != a.run.RunID || j.Attempt != a.run.Attempt || !valid || seen[j.ID] || (check != 0 && checks[check]) {
				return nil, ErrObservation
			}
			seen[j.ID] = true
			if check != 0 {
				checks[check] = true
			}
			jobs = append(jobs, CIJobCheckLink{j.ID, check})
		}
		if next == 0 {
			break
		}
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].JobID < jobs[j].JobID })
	return jobs, nil
}

type ciDefinitionAttemptWire struct {
	ID         int64           `json:"id"`
	WorkflowID int64           `json:"workflow_id"`
	Attempt    int64           `json:"run_attempt"`
	Repo       ciRepoWire      `json:"repository"`
	Path       json.RawMessage `json:"path"`
	Refs       json.RawMessage `json:"referenced_workflows"`
}

func (w *ciDefinitionAttemptWire) UnmarshalJSON(raw []byte) error {
	type plain ciDefinitionAttemptWire
	return ciObject(raw, (*plain)(w), "path", "referenced_workflows")
}
func (s *CIHealthSource) readDefinitionProjection(ctx context.Context, r CIRepository, run CIRun) (ciAttemptDefinitionProjection, error) {
	var w ciDefinitionAttemptWire
	if s.client.get(ctx, ciRoot(r)+ciAttemptPath(run.RunID, run.Attempt), url.Values{}, &w) != nil || w.ID != run.RunID || w.WorkflowID != run.WorkflowID || w.Attempt != run.Attempt || !w.Repo.matches(r) {
		return ciAttemptDefinitionProjection{}, ErrObservation
	}
	d := ciProjectDefinition(w.Path, w.Refs)
	if !d.ok {
		return ciAttemptDefinitionProjection{}, ErrObservation
	}
	return d, nil
}
