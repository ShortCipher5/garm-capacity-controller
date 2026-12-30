// Command capacity-catalog-review reads synthetic JSON from stdin. It has
// no database, network, provider or profile mutation path.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

type resources = admission.Resources

type profile struct {
	Team, Name, Revision string
	Aliases              []string
	CPU, Memory, Storage string
}

func (p profile) id() string { return p.Team + "/" + p.Name + "@" + p.Revision }

type caller struct {
	Repository, Workflow, Selector string
	CadenceDays                    int
}

type catalog struct {
	Revision string
	Profiles []string
	Callers  []caller
}

type placement struct {
	Run, Repository, Profile string
	AgeDays                  int
	Held                     bool
	Available                resources
}

type fixture struct {
	Deprecating           []string
	ElapsedDays           int
	WindowDays, GraceDays int
	MissingDays           []int
	Teams                 map[string][]string
	Definitions           []profile
	Before, After         catalog
	Proposals             []catalog
	Placements            []placement
}

type resolution struct {
	Repository, Workflow, Status string
	Candidates                   []string
}

type usage struct {
	Size                                  resources
	Uses, OutsideSample, Held, References int
	LongestCadenceDays                    int
	Status                                string
	WholeCoreCompatible                   bool
}

type review struct {
	Revision   string
	Accepted   bool
	Resolution []resolution
	Usage      map[string]*usage
}

type repricing struct {
	Revision                string
	Admitted, Inflated      []string
	Impossible              []string
	Replacement             map[string]string
	Additional, ModeledCost resources
}

type report struct {
	Scope                 string
	WindowDays, GraceDays int
	MissingDays           []int
	Before, After         review
	RemainingByRepository map[string][]string
	RemainingCounts       map[string]int
	RemainingCallers      int
	RetirementBlocked     bool
	GraceDaysRemaining    int
	ReviewPhase           string
	RetainedProfiles      map[string]string
	Retained              map[string]resources
	OriginalTotal         resources
	Comparisons           []repricing
}

var (
	invalid = errors.New("invalid synthetic catalog, scope, quantity or placement")
	name    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	amount  = regexp.MustCompile(`^([0-9]{1,16}(\.[0-9]{1,9})?)(m|core|MiB|GiB|MB|GB)$`)
)

// Normalize exactly, rounding a positive fractional ledger unit upward.
// A decimal GB is 10^9 bytes. A binary GiB is 2^30 bytes.
func normalize(raw string, cpu bool) (int64, error) {
	m := amount.FindStringSubmatch(raw)
	if m == nil || cpu != (m[3] == "m" || m[3] == "core") {
		return 0, invalid
	}
	v, ok := new(big.Rat).SetString(m[1])
	if !ok {
		return 0, invalid
	}
	switch m[3] {
	case "core":
		v.Mul(v, big.NewRat(1000, 1))
	case "GB":
		v.Mul(v, big.NewRat(1000000000, 1<<20))
	case "MB":
		v.Mul(v, big.NewRat(1000000, 1<<20))
	case "GiB":
		v.Mul(v, big.NewRat(1024, 1))
	}
	n, rem := new(big.Int).QuoRem(v.Num(), v.Denom(), new(big.Int))
	if rem.Sign() != 0 {
		n.Add(n, big.NewInt(1))
	}
	if !n.IsInt64() || n.Int64() > 1<<40 {
		return 0, invalid
	}
	return n.Int64(), nil
}

type entry struct {
	profile
	size resources
}

type index map[string]entry

func definitions(list []profile) (index, error) {
	if len(list) == 0 || len(list) > 256 {
		return nil, invalid
	}
	idx := index{}
	for _, p := range list {
		id := p.id()
		if !name.MatchString(p.Team) || !name.MatchString(p.Name) || !name.MatchString(p.Revision) ||
			idx[id].Team != "" || len(p.Aliases) > 16 {
			return nil, invalid
		}
		for i, a := range p.Aliases {
			if !name.MatchString(a) || slices.Contains(p.Aliases[:i], a) {
				return nil, invalid
			}
		}
		c, e := normalize(p.CPU, true)
		m, f := normalize(p.Memory, false)
		d, g := normalize(p.Storage, false)
		if e != nil || f != nil || g != nil || c == 0 || m == 0 {
			return nil, fmt.Errorf("%w at %s", invalid, id)
		}
		idx[id] = entry{p, resources{CPU: c, RAM: m, Disk: d, Runners: 1}}
	}
	return idx, nil
}

func (f fixture) review(idx index, c catalog) (review, error) {
	r := review{Revision: c.Revision, Usage: map[string]*usage{}, Accepted: true}
	if !name.MatchString(c.Revision) || len(c.Profiles) == 0 || len(c.Profiles) > len(idx) || len(c.Callers) > 1024 {
		return r, invalid
	}
	for _, id := range c.Profiles {
		p, ok := idx[id]
		if !ok || r.Usage[id] != nil {
			return r, invalid
		}
		r.Usage[id] = &usage{Size: p.size, WholeCoreCompatible: p.size.CPU%1000 == 0}
	}
	seen := map[[2]string]bool{}
	for _, w := range c.Callers {
		key := [2]string{w.Repository, w.Workflow}
		if seen[key] || !name.MatchString(w.Workflow) || len(f.Teams[w.Repository]) == 0 ||
			w.CadenceDays < 0 || w.CadenceDays > 3650 || w.Selector == "" || len(w.Selector) > 194 {
			return r, invalid
		}
		seen[key] = true
		row := resolution{Repository: w.Repository, Workflow: w.Workflow}
		for id, u := range r.Usage {
			p := idx[id]
			if !slices.Contains(f.Teams[w.Repository], p.Team) {
				continue
			}
			if w.Selector == id || w.Selector == p.Name || slices.Contains(p.Aliases, w.Selector) {
				row.Candidates = append(row.Candidates, id)
				u.References++
				u.LongestCadenceDays = max(u.LongestCadenceDays, w.CadenceDays)
			}
		}
		slices.Sort(row.Candidates)
		switch len(row.Candidates) {
		case 0:
			row.Status, r.Accepted = "unresolved", false
		case 1:
			row.Status = "pinned"
		default:
			row.Status, r.Accepted = "ambiguous", false
		}
		r.Resolution = append(r.Resolution, row)
	}
	for _, record := range f.Placements {
		if u := r.Usage[record.Profile]; u != nil {
			if record.AgeDays < f.WindowDays {
				u.Uses++
			} else {
				u.OutsideSample++
			}
			if record.Held {
				u.Held++
			}
		}
	}
	for _, u := range r.Usage {
		switch {
		case u.Held > 0:
			u.Status = "held"
		case u.Uses > 0:
			u.Status = "observed"
		case u.OutsideSample > 0 || u.LongestCadenceDays > f.WindowDays:
			u.Status = "demand_outside_window"
		case u.References > 0:
			u.Status = "referenced"
		case len(f.MissingDays) > 0 || !r.Accepted:
			u.Status = "incomplete_evidence"
		default:
			u.Status = "unused_in_window"
		}
	}
	return r, nil
}

func covers(have, need resources) bool {
	return have.CPU >= need.CPU && have.RAM >= need.RAM && have.Disk >= need.Disk && have.Runners >= need.Runners
}

// At most 4096 runs and 2^40 per component. Totals fit signed int64.
func plus(a, b resources) resources {
	return resources{CPU: a.CPU + b.CPU, RAM: a.RAM + b.RAM, Disk: a.Disk + b.Disk, Runners: a.Runners + b.Runners}
}

func (f fixture) reprice(idx index, c catalog) repricing {
	r := repricing{Revision: c.Revision, Replacement: map[string]string{}}
	ids := slices.Clone(c.Profiles)
	slices.SortFunc(ids, func(a, b string) int {
		x, y := idx[a].size, idx[b].size
		return cmp.Or(cmp.Compare(x.CPU, y.CPU), cmp.Compare(x.RAM, y.RAM), cmp.Compare(x.Disk, y.Disk), cmp.Compare(a, b))
	})
	for _, run := range f.Placements {
		original := idx[run.Profile].size
		for _, id := range ids {
			p := idx[id]
			if !slices.Contains(f.Teams[run.Repository], p.Team) || !covers(p.size, original) || !covers(run.Available, p.size) {
				continue
			}
			r.Replacement[run.Run] = id
			r.Admitted = append(r.Admitted, run.Run)
			r.ModeledCost = plus(r.ModeledCost, p.size)
			if p.size != original {
				r.Inflated = append(r.Inflated, run.Run)
				r.Additional = plus(r.Additional, resources{CPU: p.size.CPU - original.CPU, RAM: p.size.RAM - original.RAM, Disk: p.size.Disk - original.Disk})
			}
			break
		}
		if r.Replacement[run.Run] == "" {
			r.Impossible = append(r.Impossible, run.Run)
		}
	}
	return r
}

func compare(f fixture) (report, error) {
	idx, err := definitions(f.Definitions)
	if err != nil {
		return report{}, err
	}
	if f.ElapsedDays < 0 || f.ElapsedDays > 3650 || f.WindowDays < 1 || f.WindowDays > 3650 || f.GraceDays < 1 || f.GraceDays > 365 ||
		len(f.Placements) > 4096 || len(f.Proposals) != 2 || len(f.Teams) == 0 || len(f.Teams) > 256 ||
		len(f.MissingDays) > f.WindowDays || len(f.Deprecating) > len(f.Before.Profiles) {
		return report{}, invalid
	}
	for i, day := range f.MissingDays {
		if day < 0 || day >= f.WindowDays || slices.Contains(f.MissingDays[:i], day) {
			return report{}, invalid
		}
	}
	for repository, teams := range f.Teams {
		if !name.MatchString(repository) || len(teams) == 0 || len(teams) > 64 {
			return report{}, invalid
		}
		for _, team := range teams {
			if !name.MatchString(team) {
				return report{}, invalid
			}
		}
	}
	result := report{Scope: "Synthetic fixture review only. Original obligations retained. No mutation or provisioning authority.",
		WindowDays: f.WindowDays, MissingDays: f.MissingDays, GraceDays: f.GraceDays,
		Retained: map[string]resources{}, RetainedProfiles: map[string]string{},
		RemainingCounts: map[string]int{}, RemainingByRepository: map[string][]string{}}
	seen := map[string]bool{}
	for _, run := range f.Placements {
		p, ok := idx[run.Profile]
		if !ok || !name.MatchString(run.Run) || seen[run.Run] || run.AgeDays < 0 ||
			!name.MatchString(run.Repository) || !covers(run.Available, p.size) {
			return report{}, invalid
		}
		seen[run.Run] = true
		result.OriginalTotal = plus(result.OriginalTotal, p.size)
		if run.Held {
			result.Retained[run.Run] = p.size
			result.RetainedProfiles[run.Run] = run.Profile
		}
	}
	if result.Before, err = f.review(idx, f.Before); err != nil {
		return report{}, err
	}
	if result.After, err = f.review(idx, f.After); err != nil || f.After.Revision == f.Before.Revision {
		return report{}, invalid
	}
	result.GraceDaysRemaining = max(0, f.GraceDays-f.ElapsedDays)
	result.RetirementBlocked = len(f.MissingDays) != 0 || !result.After.Accepted || !result.Before.Accepted
	for i, id := range f.Deprecating {
		if result.Before.Usage[id] == nil || slices.Contains(f.Deprecating[:i], id) {
			return report{}, invalid
		}
		if result.Before.Usage[id].Held > 0 {
			result.RetirementBlocked = true
		}
	}
	for i, row := range result.After.Resolution {
		caller := f.After.Callers[i]
		if slices.Contains(f.Deprecating, caller.Selector) || slices.ContainsFunc(row.Candidates, func(id string) bool {
			return slices.Contains(f.Deprecating, id)
		}) {
			result.RemainingByRepository[row.Repository] = append(result.RemainingByRepository[row.Repository], row.Workflow)
			result.RemainingCounts[row.Repository]++
			result.RemainingCallers++
			result.RetirementBlocked = true
		}
	}
	switch {
	case len(f.Deprecating) == 0:
		result.ReviewPhase = "no_deprecation"
	case result.GraceDaysRemaining > 0:
		result.ReviewPhase, result.RetirementBlocked = "grace_period", true
	case result.RetirementBlocked:
		result.ReviewPhase = "past_grace_review_blockers"
	default:
		result.ReviewPhase = "manual_review_due"
	}
	revisions := map[string]bool{f.Before.Revision: true, f.After.Revision: true}
	for _, proposal := range f.Proposals {
		if revisions[proposal.Revision] || !name.MatchString(proposal.Revision) || len(proposal.Profiles) == 0 ||
			len(proposal.Profiles) >= len(f.After.Profiles) || len(proposal.Callers) != 0 {
			return report{}, invalid
		}
		revisions[proposal.Revision] = true
		for i, id := range proposal.Profiles {
			if result.After.Usage[id] == nil || slices.Contains(proposal.Profiles[:i], id) {
				return report{}, invalid
			}
		}
		result.Comparisons = append(result.Comparisons, f.reprice(idx, proposal))
	}
	return result, nil
}

func run(in io.Reader, out io.Writer) error {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit || !json.Valid(raw) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var f fixture
	if d.Decode(&f) != nil {
		return invalid
	}
	result, err := compare(f)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return err
	}
	if !result.After.Accepted {
		return errors.New("candidate catalog has unresolved or ambiguous callers")
	}
	return nil
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
