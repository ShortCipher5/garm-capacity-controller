package adminview

import (
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Do not publish route names, competing groups or policy documents to a
// scoped reader. The comparison needs only the objective and its revision.
type serviceClass struct {
	Revision, P95, Maximum int64
}

func classOf(scope *targetScope) *serviceClass {
	if scope == nil || scope.Max <= 0 {
		return nil
	}
	return &serviceClass{scope.Revision, scope.P95, scope.Max}
}

type observedObjective struct {
	Group, Workflow, Job string
	Queued, Assigned     *serviceClass
	Last                 map[string]closingClass
}

type closingClass struct {
	At    int64
	Class *serviceClass
}

func periodObjective(repo string, j ciRecordedJob, sample targetSample) *observedObjective {
	o := &observedObjective{Group: j.GroupID, Workflow: j.Workflow, Job: j.Job, Last: map[string]closingClass{}}
	if sample.Key != recordedID(j) {
		return o
	}
	for _, t := range []*targetScope{sample.Queued, sample.Assigned} {
		if t != nil && t.Repo != "" && t.Repo != repo {
			return o
		}
	}
	o.Queued, o.Assigned = classOf(sample.Queued), classOf(sample.Assigned)
	return o
}

func observeClosingClasses(b *periodBook, schedules []PeriodSchedule, v admission.ForecastLedger) {
	for _, p := range schedules {
		if p.Period != "weekly" || p.Mode == "cancelled" {
			continue
		}
		// Use only observations inside the completion week. A later
		// revision cannot retroactively become the closing classification.
		day, _ := p.window(v.At)
		from := p.due(day, 0)
		if !v.At.Before(p.due(p.shift(day, 1), 0)) {
			from = p.due(p.shift(day, 1), 0)
		}
		for _, x := range b.Jobs {
			o := x.Objective
			if o == nil || x.At < from.Unix() || x.At > v.At.Unix() || p.Scope != "fleet" && p.Scope != "repository/"+x.Repo {
				continue
			}
			if o.Last == nil {
				o.Last = map[string]closingClass{}
			}
			seen := closingClass{At: v.At.Unix()}
			if t, ok := v.Policy.Targets.Resolve(o.Group, x.Repo, o.Workflow); ok {
				seen.Class = &serviceClass{v.Policy.Revision, t.P95, t.Max}
			}
			o.Last[p.Scope] = seen
		}
	}
}

type weeklyRow struct {
	Workflow, Job             string
	Wait                      int64
	Queued, Assigned, Closing *serviceClass
	LastSeen                  *time.Time
	Outcome, Retrospective    string
}

func serviceOutcome(wait int64, class *serviceClass) string {
	if class == nil || wait < 0 {
		return "unknown"
	}
	if wait > class.Maximum {
		return "breached"
	}
	return "met"
}

type weeklyService struct {
	Observed, Covered, Met, Reclassified, UnknownClose int
	Rows                                               []weeklyRow
}

func weekReview(jobs map[string]periodJob, scope string, from, end time.Time) *weeklyService {
	w := &weeklyService{}
	var ids []string
	for id, j := range jobs {
		if j.At >= from.Unix() && j.At < end.Unix() && (scope == "fleet" || scope == "repository/"+j.Repo) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		j := jobs[id]
		row := weeklyRow{Wait: j.Wait}
		if o := j.Objective; o != nil {
			row.Workflow, row.Job = o.Workflow, o.Job
			row.Queued, row.Assigned = o.Queued, o.Assigned
			if last, ok := o.Last[scope]; ok && last.At >= j.At && last.At < end.Unix() {
				at := time.Unix(last.At, 0).UTC()
				row.LastSeen, row.Closing = &at, last.Class
			}
		}
		row.Outcome = serviceOutcome(j.Wait, row.Queued)
		row.Retrospective = serviceOutcome(j.Wait, row.Closing)
		w.Observed++
		if row.Outcome != "unknown" {
			w.Covered++
			if row.Outcome == "met" {
				w.Met++
			}
		}
		if row.Closing == nil {
			w.UnknownClose++
		} else if row.Queued != nil && (row.Queued.P95 != row.Closing.P95 || row.Queued.Maximum != row.Closing.Maximum) {
			w.Reclassified++
		}
		// Bound the retained edition and the aggregate response. Count every
		// authorized row even when only a sample of the details is visible.
		if len(w.Rows) < 16 {
			w.Rows = append(w.Rows, row)
		}
	}
	return w
}
