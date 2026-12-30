// Command capacity-build-study compares anonymous CI Health timing fixtures.
// It accepts no logs, cache objects, credentials, planner or ledger handles.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

type cohort struct {
	Workflow, Revision, Profile int64
	CPU, RAM, Disk              int64
}

type interval struct {
	Phase string
	From  int64
	To    int64
}

type candidate struct {
	Host     int
	Eligible bool
	Rank     int
	// Age is absent when the matching synthetic artifact was not observed.
	Age *int64
}

type build struct {
	cohort
	Run        int64
	Duration   int64
	Cache      string
	Phases     []interval
	Candidates []candidate
}

type image struct {
	BaselineRun                                           int64
	BaselineBoot, PreparedBoot, Prepare, Setup, Execution int64
	FailedStarts, Reuse                                   []int64
}

type fixture struct {
	Version int
	Builds  []build
	Image   *image
}

type measurement struct {
	cohort
	Run, Total, Setup, Execution, Uncovered int64
	Cache                                   string
	Before, Local, StaleHints               int
}

type comparison struct {
	cohort
	Pairs, Unpaired                          int
	ColdSeconds, WarmSeconds                 int64
	CompletePhasePairs                       int
	SetupSavedSeconds, ExecutionSavedSeconds int64
}

type imageEstimate struct {
	Reuse, FailureOverhead, Baseline, Proposed, NetSaved int64
}

type report struct {
	Version                 int
	Advisory                bool
	Rows                    []measurement
	CacheCounts             map[string]int
	ByRevision              []comparison
	Unpaired                int
	Image                   []imageEstimate
	BeforeHosts, LocalHosts map[int]int
	PeakShareChangeBP       int
}

// Construct one independent successful synthetic attempt per input run.
// Use CI Health's own validation and observed endpoints for every phase.
func measure(b build) (measurement, error) {
	m := measurement{cohort: b.cohort, Run: b.Run, Cache: b.Cache}
	if b.Revision < 1 || b.Profile < 1 || b.CPU < 1 || b.RAM < 1 || b.Disk < 1 || b.Duration < 1 || b.Duration > 86400 || len(b.Phases) > 64 || len(b.Candidates) > 32 {
		return m, cihealth.ErrTimingFacts
	}
	switch b.Cache {
	case "":
		m.Cache = "unobserved"
	case "miss", "restored":
	default:
		return m, cihealth.ErrTimingFacts
	}
	key := cihealth.AttemptKey{Source: "fixture", RepositoryID: 1, WorkflowID: b.Workflow, RunID: b.Run, Attempt: 1}
	clock := func(from, to int64) cihealth.Clock {
		return cihealth.Clock{Phase: cihealth.Completed, Conclusion: cihealth.ConclusionSuccess, StartedAt: time.Unix(1700000000+from, 0), CompletedAt: time.Unix(1700000000+to, 0)}
	}
	job := cihealth.JobFacts{Key: cihealth.JobKey{Attempt: key, JobID: b.Run}, Clock: clock(0, b.Duration)}
	phases := slices.Clone(b.Phases)
	slices.SortFunc(phases, func(a, b interval) int { return cmp.Compare(a.From, b.From) })
	var end int64
	for i, p := range phases {
		if p.From < end || p.To <= p.From || p.To > b.Duration || p.Phase != "setup" && p.Phase != "execution" {
			return m, cihealth.ErrTimingFacts
		}
		job.Steps = append(job.Steps, cihealth.StepFacts{
			Key: cihealth.StepKey{Job: job.Key, Number: int64(i + 1)}, Clock: clock(p.From, p.To),
		})
		end = p.To
	}
	timing, err := cihealth.Measure(cihealth.AttemptFacts{Key: key, AsOf: job.Clock.CompletedAt, Clock: job.Clock, Jobs: []cihealth.JobFacts{job}})
	if err != nil {
		return m, err
	}
	m.Total = int64(timing.Jobs[0].Execution.Duration / time.Second)
	for i, step := range timing.Jobs[0].Steps {
		n := int64(step.Duration.Duration / time.Second)
		if phases[i].Phase == "setup" {
			m.Setup += n
		} else {
			m.Execution += n
		}
	}
	m.Uncovered = m.Total - m.Setup - m.Execution
	if m.Uncovered < 0 {
		return m, cihealth.ErrTimingFacts
	}
	seen := map[int]bool{}
	bestRank, local := 0, false
	for _, c := range b.Candidates {
		if c.Host < 1 || c.Host > 32 || seen[c.Host] || c.Rank < 1 || c.Rank > 32 {
			return m, cihealth.ErrTimingFacts
		}
		seen[c.Host] = true
		if !c.Eligible {
			continue
		}
		fresh := c.Age != nil && *c.Age >= 0 && *c.Age < 600
		if c.Age != nil && !fresh {
			m.StaleHints++
		}
		if bestRank == 0 || c.Rank < bestRank {
			bestRank, m.Before, m.Local, local = c.Rank, c.Host, c.Host, fresh
		} else if c.Rank == bestRank {
			m.Before = min(m.Before, c.Host)
			if fresh && !local || fresh == local && c.Host < m.Local {
				m.Local, local = c.Host, fresh
			}
		}
	}
	return m, nil
}

func estimate(x image, baseline measurement) ([]imageEstimate, error) {
	if x.BaselineBoot <= 0 || x.PreparedBoot <= 0 || x.Prepare <= 0 || x.Setup <= 0 || x.Execution <= 0 || x.FailedStarts == nil || len(x.FailedStarts) > 32 || len(x.Reuse) == 0 || len(x.Reuse) > 32 {
		return nil, cihealth.ErrTimingFacts
	}
	for _, n := range append([]int64{x.BaselineBoot, x.PreparedBoot, x.Prepare, x.Setup, x.Execution}, x.FailedStarts...) {
		if n < 0 || n > 86400 {
			return nil, cihealth.ErrTimingFacts
		}
	}
	var failure int64
	for _, n := range x.FailedStarts {
		failure += n
	}
	var rows []imageEstimate
	for _, n := range x.Reuse {
		if n < 1 || n > 10000 {
			return nil, cihealth.ErrTimingFacts
		}
		before := n * (x.BaselineBoot + baseline.Total)
		after := x.Prepare + failure + n*(x.PreparedBoot+x.Setup+x.Execution)
		rows = append(rows, imageEstimate{n, failure, before, after, before - after})
	}
	return rows, nil
}

func review(f fixture) (report, error) {
	if f.Version != 1 || len(f.Builds) == 0 || len(f.Builds) > 256 {
		return report{}, cihealth.ErrTimingFacts
	}
	r := report{Version: f.Version, Advisory: true, CacheCounts: map[string]int{"unobserved": 0, "miss": 0, "restored": 0}, BeforeHosts: map[int]int{}, LocalHosts: map[int]int{}}
	builds := slices.Clone(f.Builds)
	slices.SortFunc(builds, func(a, b build) int { return cmp.Compare(a.Run, b.Run) })
	groups := map[cohort]map[string][]measurement{}
	var order []cohort
	var placed, beforePeak, afterPeak int
	for i, b := range builds {
		if i > 0 && builds[i-1].Run == b.Run {
			return report{}, cihealth.ErrTimingFacts
		}
		m, err := measure(b)
		if err != nil {
			return report{}, err
		}
		r.Rows = append(r.Rows, m)
		r.CacheCounts[m.Cache]++
		if groups[m.cohort] == nil {
			order = append(order, m.cohort)
			groups[m.cohort] = map[string][]measurement{}
		}
		g := groups[m.cohort]
		g[m.Cache] = append(g[m.Cache], m)
		if m.Before != 0 {
			placed++
			r.BeforeHosts[m.Before]++
			r.LocalHosts[m.Local]++
			beforePeak = max(beforePeak, r.BeforeHosts[m.Before])
			afterPeak = max(afterPeak, r.LocalHosts[m.Local])
		}
	}
	if placed > 0 {
		r.PeakShareChangeBP = (afterPeak - beforePeak) * 10000 / placed
	}
	for _, key := range order {
		g := groups[key]
		cold, warm := g["miss"], g["restored"]
		pairs := min(len(cold), len(warm))
		row := comparison{cohort: key, Pairs: pairs, Unpaired: len(cold) + len(warm) + len(g["unobserved"]) - 2*pairs}
		for i := 0; i < pairs; i++ {
			a, b := cold[i], warm[i]
			row.ColdSeconds += a.Total
			row.WarmSeconds += b.Total
			if a.Uncovered == 0 && b.Uncovered == 0 {
				row.CompletePhasePairs++
				row.SetupSavedSeconds += a.Setup - b.Setup
				row.ExecutionSavedSeconds += a.Execution - b.Execution
			}
		}
		r.Unpaired += row.Unpaired
		r.ByRevision = append(r.ByRevision, row)
	}
	if f.Image != nil {
		// The designated baseline must be a complete cold observation.
		idx := slices.IndexFunc(r.Rows, func(m measurement) bool { return m.Run == f.Image.BaselineRun })
		if idx < 0 || r.Rows[idx].Cache != "miss" || r.Rows[idx].Uncovered > 0 {
			return report{}, cihealth.ErrTimingFacts
		}
		var err error
		r.Image, err = estimate(*f.Image, r.Rows[idx])
		if err != nil {
			return report{}, err
		}
	}
	return r, nil
}

func run(in io.Reader, out io.Writer) error {
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit || !json.Valid(raw) {
		return cihealth.ErrTimingFacts
	}
	var f fixture
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil {
		return cihealth.ErrTimingFacts
	}
	result, err := review(f)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func main() {
	if len(os.Args) != 1 || run(os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "Expected one bounded synthetic CI Health fixture on stdin.")
		os.Exit(1)
	}
}
