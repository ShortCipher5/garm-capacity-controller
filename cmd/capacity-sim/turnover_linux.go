package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"time"

	broker "github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

// A virtual one-slot fleet for reviewing planning decisions. Host effects,
// assignments and retirement receipts are model inputs. No real grant,
// inventory, storage, registration or terminal observation is produced.
type turnoverModel struct {
	Queue                                 []broker.QueuedDemand
	Original                              *broker.Assignment
	At                                    time.Time
	Arrivals, Reserved, Started, Finished int
	Withdrawn, Cancelled, Released        int
}

func (m *turnoverModel) plan(heavyAvailable bool) ([]broker.Assignment, error) {
	budget := broker.Resources{12000, 24576, 81920, 1}
	available := budget
	var charges []broker.Charge
	if a := m.Original; a != nil {
		charges = append(charges, broker.Charge{ID: a.JobID, Host: a.Host, Pool: a.Pool, Resources: a.Resources})
		for i, v := range a.Resources {
			available[i] -= v
		}
	}
	snap := broker.Snapshot{Revision: "simulation", ObservedAt: m.At, Complete: true, Global: budget, Charges: charges,
		Groups:       &broker.GroupHeadroom{ByHost: map[string]string{"s": "shared", "l": "shared"}, ByPool: map[string]string{"a": "shared", "b": "shared"}, Remaining: map[string]broker.Resources{"shared": available}},
		Hosts:        map[string]broker.Host{"s": {Budget: broker.Resources{4000, 8192, 20480, 1}, AcceptNew: true}, "l": {Budget: budget, AcceptNew: heavyAvailable}},
		Repositories: map[string]broker.Repository{"A": {MaxRunners: 1, Weight: 1}, "B": {MaxRunners: 1, Weight: 2}},
		Pools: map[string]broker.Pool{
			"a": {Repository: "A", Size: broker.Resources{1000, 2048, 4096, 1}, SizeProfile: "small", Hosts: []string{"s"}, MaxRunners: 1},
			"b": {Repository: "B", Size: broker.Resources{8000, 12288, 40960, 1}, SizeProfile: "heavy", Hosts: []string{"l"}, MaxRunners: 1},
		}}
	p, err := broker.BuildForJobs(snap, broker.Options{Now: m.At, MaxAge: time.Minute, MaxAssignments: 2}, m.Queue)
	return p.Assignments, err
}

// Reconstruct the disposable simulation state from a closed file between
// events. Only the simulated clock and workload survive this interruption.
func (m *turnoverModel) resume() error {
	f, err := os.CreateTemp("", "capacity-sim-turnover-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(m)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}
	var saved turnoverModel
	if err := json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	*m = saved
	return nil
}

func turnoverReport(out io.Writer, bursts int, seed uint64, receipts int) error {
	if bursts < 1 || bursts > 100 || receipts < -1 || receipts > bursts*9 {
		return errors.New("use 1 to 100 bursts and a retirement limit between 0 and nine per burst")
	}
	rng := rand.New(rand.NewPCG(seed, 1))
	m := turnoverModel{At: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}
	w := csv.NewWriter(out)
	if err := w.Write([]string{"synthetic_utc", "event", "job", "pool", "host", "wait_s", "queue", "arrivals", "reserved", "started", "completed", "withdrawn", "cancelled", "released", "charged", "proposals"}); err != nil {
		return err
	}
	emit := func(event string, a broker.Assignment, wait string, heavy bool) error {
		proposed, err := m.plan(heavy)
		if err != nil {
			return err
		}
		var used int64
		if m.Original != nil {
			used = m.Original.Resources[3]
		}
		n := strconv.Itoa
		return w.Write([]string{m.At.Format(time.RFC3339), event, a.JobID, a.Pool, a.Host, wait, n(len(m.Queue)), n(m.Arrivals), n(m.Reserved), n(m.Started), n(m.Finished), n(m.Withdrawn), n(m.Cancelled), n(m.Released), strconv.FormatInt(used, 10), n(len(proposed))})
	}
	for burst := 0; burst < bursts; burst++ {
		// Alternating pool identity with simultaneous arrivals. Redeliver two
		// seeded observations before withdrawing the last distinct request.
		for j := 0; j < 12; j++ {
			i := j
			if i >= 10 {
				i = rng.IntN(10)
			}
			id := fmt.Sprintf("job-%04d", burst*10+i)
			pool := []string{"a", "b"}[(i+burst)%2]
			event := "duplicate"
			if !slices.ContainsFunc(m.Queue, func(q broker.QueuedDemand) bool { return q.ID == id }) {
				m.Queue = append(m.Queue, broker.QueuedDemand{ID: id, Candidates: []string{pool}, CreatedAt: m.At})
				m.Arrivals++
				event = "arrival"
			}
			if err := emit(event, broker.Assignment{JobID: id, Pool: pool}, "", false); err != nil {
				return err
			}
		}
		last := m.Queue[len(m.Queue)-1]
		m.Queue = m.Queue[:len(m.Queue)-1]
		m.Withdrawn++
		if err := emit("withdrawn", broker.Assignment{JobID: last.ID, Pool: last.Candidates[0]}, "", false); err != nil {
			return err
		}
		for step := 0; len(m.Queue) > 0; step++ {
			plan, err := m.plan(step != 0)
			if err != nil {
				return err
			}
			if len(plan) != 1 {
				return fmt.Errorf("cannot select a single original at %s", m.At)
			}
			a := plan[0]
			pos := slices.IndexFunc(m.Queue, func(q broker.QueuedDemand) bool { return q.ID == a.JobID })
			if pos < 0 {
				return errors.New("unknown demand")
			}
			wait := strconv.Itoa(int(m.At.Sub(m.Queue[pos].CreatedAt) / time.Second))
			m.Queue = slices.Delete(m.Queue, pos, pos+1)
			m.Original = &a
			m.Reserved++
			if err := emit("reserved", a, "", true); err != nil {
				return err
			}
			if step == 1 {
				if err := m.resume(); err != nil {
					return err
				}
				if m.Original == nil || *m.Original != a {
					return errors.New("reservation unavailable after interruption")
				}
				a = *m.Original
				if err := emit("retry-after-lost-reply", a, "", true); err != nil {
					return err
				}
			}
			m.Started++
			if err := emit("assigned", a, wait, true); err != nil {
				return err
			}
			duration := 5 * time.Second
			if a.Pool == "b" {
				duration = 10 * time.Second
			}
			event := "completed"
			if step == 4 {
				m.Cancelled++
				duration = time.Second
				event = "cancelled"
			} else {
				m.Finished++
			}
			m.At = m.At.Add(duration)
			if err := emit(event, a, "", true); err != nil {
				return err
			}
			if step == 4 {
				if err := m.resume(); err != nil {
					return err
				}
				if m.Original == nil {
					return errors.New("missing unresolved original")
				}
				if err := emit("resumed-awaiting-proof", *m.Original, "", true); err != nil {
					return err
				}
			}
			// A missing modeled receipt ends the trace with the original charged.
			if receipts == m.Released {
				if err := emit("evidence-unavailable", *m.Original, "", true); err != nil {
					return err
				}
				w.Flush()
				return w.Error()
			}
			if *m.Original != a {
				return errors.New("retirement does not match the original")
			}
			m.Original = nil
			m.Released++
			if err := emit("retired", a, "", true); err != nil {
				return err
			}
			if step == 5 {
				if err := m.resume(); err != nil {
					return err
				}
				if err := emit("resumed-after-retirement", a, "", true); err != nil {
					return err
				}
			}
		}
		m.At = m.At.Add(time.Hour)
		if err := emit("quiet", broker.Assignment{}, "", true); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
