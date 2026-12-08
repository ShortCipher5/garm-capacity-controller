package demandrepair

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const exactQueuedJobBudget = 5 * time.Second

// ExactQueuedJob is scoped, read-only evidence from one bounded observation.
// GitHub attempt metadata and jobs are separate reads, not an atomic snapshot.
type ExactQueuedJob struct {
	RepositoryID, RunID, Attempt, JobID int64
	GARMRepository, SourceID            string
	ObservedFrom, ObservedThrough       time.Time
	Labels                              []string
}

// ObserveExactQueuedJob checks untrusted run/attempt hints against the enrolled
// repository, then inspects one complete exact-attempt job page. Larger attempts
// are deliberately unsupported here; absence and incomplete data fail closed.
func (s *CIHealthSource) ObserveExactQueuedJob(ctx context.Context, garmID string, jobID, runID, attempt int64, expectedLabels []string) (ExactQueuedJob, error) {
	fail := func() (ExactQueuedJob, error) { return ExactQueuedJob{}, ErrObservation }
	if ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, exactQueuedJobBudget)
	defer cancel()
	repo, ok := s.enrolled(ctx, garmID)
	labels, labelsOK := exactQueuedLabels(expectedLabels)
	if !ok || !labelsOK || jobID <= 0 || runID <= 0 || attempt <= 0 || repo.GitHubID <= 0 {
		return fail()
	}
	scoped, err := s.ReadCIAttempt(ctx, garmID, runID, attempt)
	if err != nil || scoped.RepositoryID() != repo.GitHubID {
		return fail()
	}
	var raw json.RawMessage
	path := ciRoot(repo) + ciAttemptPath(runID, attempt) + "/jobs"
	if s.client.get(ctx, path, ciPageQuery(1), &raw) != nil {
		return fail()
	}
	got, found := exactQueuedPage(raw, jobID, runID, attempt, labels)
	finished := time.Now()
	if !found || ctx.Err() != nil || finished.Sub(started) >= exactQueuedJobBudget ||
		finished.Round(0).Before(started.Round(0)) {
		return fail()
	}
	return ExactQueuedJob{
		RepositoryID: repo.GitHubID, RunID: runID, Attempt: attempt, JobID: jobID,
		GARMRepository: garmID, SourceID: s.SourceID(), Labels: got,
		ObservedFrom: started.UTC(), ObservedThrough: finished.UTC(),
	}, nil
}

func exactQueuedPage(raw json.RawMessage, jobID, runID, attempt int64, labels []string) ([]string, bool) {
	var page map[string]json.RawMessage
	var total int
	var jobs []json.RawMessage
	if ciObject(raw, &page) != nil || json.Unmarshal(page["total_count"], &total) != nil ||
		json.Unmarshal(page["jobs"], &jobs) != nil || total <= 0 || total > CIPerPage || total != len(jobs) {
		return nil, false
	}
	seen := map[int64]bool{}
	var matched []string
	for _, item := range jobs {
		var obj map[string]json.RawMessage
		var id, actualRun int64
		if ciObject(item, &obj) != nil || json.Unmarshal(obj["id"], &id) != nil || id <= 0 ||
			seen[id] || json.Unmarshal(obj["run_id"], &actualRun) != nil || actualRun != runID {
			return nil, false
		}
		seen[id] = true
		if reported, present := obj["run_attempt"]; present {
			var n int64
			if json.Unmarshal(reported, &n) != nil || n != attempt {
				return nil, false
			}
		}
		if id != jobID {
			continue
		}
		var status string
		var got []string
		if json.Unmarshal(obj["status"], &status) != nil || status != "queued" ||
			!exactQueuedEmpty(obj["runner_id"], "0") || !exactQueuedEmpty(obj["runner_name"], `""`) ||
			!exactQueuedEmpty(obj["conclusion"], `""`) ||
			!exactQueuedEmpty(obj["started_at"], "") || !exactQueuedEmpty(obj["completed_at"], "") ||
			json.Unmarshal(obj["labels"], &got) != nil {
			return nil, false
		}
		sorted, valid := exactQueuedLabels(got)
		if !valid || len(sorted) != len(labels) {
			return nil, false
		}
		for i := range labels {
			if labels[i] != sorted[i] {
				return nil, false
			}
		}
		matched = sorted
	}
	return matched, matched != nil
}

func exactQueuedEmpty(raw json.RawMessage, zero string) bool {
	value := strings.TrimSpace(string(raw))
	return value == "null" || zero != "" && value == zero
}

func exactQueuedLabels(labels []string) ([]string, bool) {
	if len(labels) == 0 || len(labels) > 100 {
		return nil, false
	}
	out := append([]string(nil), labels...)
	sort.Strings(out)
	for i, label := range out {
		if len(label) == 0 || len(label) > 256 || !utf8.ValidString(label) ||
			strings.TrimSpace(label) != label || strings.IndexFunc(label, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		}) >= 0 || i > 0 && out[i-1] == label {
			return nil, false
		}
	}
	return out, true
}
