package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type Config struct {
	Directory    string        `json:"directory"`
	Console      string        `json:"console"`
	Destinations []Destination `json:"destinations"`
}
type Notice struct {
	Key, Kind, Recipient, Audience, Revision, Summary string
	At, Until                                         time.Time
}
type Source func() []Notice
type Entry struct {
	Key         string    `json:"key"`
	Destination string    `json:"destination"`
	State       string    `json:"state"`
	Reason      string    `json:"reason"`
	Payload     Payload   `json:"payload"`
	At          time.Time `json:"at"`
	Until       time.Time `json:"until"`
	Changed     time.Time `json:"changed"`
	Next        time.Time `json:"next,omitzero"`
	Attempts    int       `json:"attempts"`
	Reviews     int       `json:"reviews"`
	Operation   string    `json:"operation,omitempty"`
	Reviewer    string    `json:"reviewer,omitempty"`
}
type journal struct {
	Cooldown map[string]time.Time `json:"cooldown,omitempty"`
	Site     string               `json:"site"`
	Rows     []Entry              `json:"rows"`
	Last     map[string]time.Time `json:"last_success"`
}
type Channel struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Channel   string  `json:"channel"`
	Recipient string  `json:"recipient"`
	Pin       string  `json:"approval_digest"`
	Ready     bool    `json:"ready"`
	Example   Payload `json:"preview"`
}
type View struct {
	Generation uint64               `json:"generation"`
	At         time.Time            `json:"observed_at"`
	Channels   []Channel            `json:"channels"`
	Rows       []Entry              `json:"rows"`
	Last       map[string]time.Time `json:"last_success"`
	Problem    string               `json:"problem,omitempty"`
}
type Service struct {
	mu         sync.Mutex
	config     Config
	site       string
	source     Source
	generation uint64
	current    func(context.Context) bool
	problem    string
}

var errBox = errors.New("delivery journal unavailable")

func Open(c Config, site string, gen uint64, current func(context.Context) bool, source Source) (*Service, error) {
	if !filepath.IsAbs(c.Directory) || !safeURL(c.Console) || len(c.Destinations) > 16 || site == "" || source == nil || current == nil {
		return nil, errBox
	}
	ids := map[string]bool{}
	for _, d := range c.Destinations {
		if !d.valid() || ids[d.ID] {
			return nil, errBox
		}
		ids[d.ID] = true
	}
	return &Service{config: c, site: notify.Hash([]any{"delivery/v1", site, c.Console}), source: source, generation: gen, current: current}, nil
}

func (s *Service) locked(fn func(*journal) bool) error {
	root := s.config.Directory
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return errBox
	}
	dir, e := os.Open(root)
	if e != nil {
		return errBox
	}
	defer dir.Close()
	st, e := dir.Stat()
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBox
	}
	j := journal{Site: s.site, Last: map[string]time.Time{}}
	path := filepath.Join(root, "outbox.v1.json")
	if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		b, e := securefiles.Read(path, 4<<20)
		if e != nil || json.Unmarshal(b, &j) != nil || j.Site != s.site || j.Last == nil || len(j.Rows) > 512 {
			return errBox
		}
	}
	if !fn(&j) {
		return nil
	}
	f, e := os.CreateTemp(root, ".delivery-")
	if e != nil {
		return errBox
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(j)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || os.Rename(f.Name(), path) != nil || dir.Sync() != nil {
		return errBox
	}
	return nil
}

func (s *Service) pin(d Destination) string { return d.pin(s.site) }
func (s *Service) reviewed(d Destination) bool {
	if d.Kind == "report" {
		return true
	}
	raw, e := securefiles.Read(d.Review, 4<<20)
	if e != nil {
		return false
	}
	var r notify.Review
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || r.Source != "recorded" {
		return false
	}
	result, e := r.Preview()
	return e == nil && result.Revision == d.Revision && result.Positive > 0 && result.Negative > 0 && result.Leads > 0 && result.Lags > 0
}

func (s *Service) payload(kind, summary string) Payload {
	if kind == "report" && summary != "Operations report available" {
		return Payload{1, kind, summary, ""}
	}
	fragment := "#incidents"
	if kind == "report" {
		fragment = "#reports"
	}
	return Payload{1, kind, summary, s.config.Console + fragment}
}
func (s *Service) match(n Notice, d Destination, at time.Time) (Entry, bool) {
	if d.Recipient != n.Recipient || d.Kind != n.Kind || d.Revision != n.Revision || d.Audience != n.Audience || n.At.After(at) || !at.Before(n.Until) || !digest.MatchString(n.Key) {
		return Entry{}, false
	}
	switch n.Summary {
	case "Critical incident", "Warning incident":
		if n.Kind != "incident" {
			return Entry{}, false
		}
	case "Operations report available", "Daily report available", "Weekly report available", "Monthly report available":
		if n.Kind != "report" {
			return Entry{}, false
		}
	default:
		return Entry{}, false
	}
	return Entry{Key: notify.Hash([]string{s.site, n.Key, s.pin(d)}), Destination: d.ID, State: "pending", Reason: "queued", Payload: s.payload(n.Kind, n.Summary), At: n.At, Until: n.Until, Changed: at}, true
}

type Review struct {
	Key        string    `json:"key"`
	Generation uint64    `json:"generation"`
	Operation  string    `json:"operation"`
	Changed    time.Time `json:"changed"`
	AcceptRisk bool      `json:"accept_duplicate_risk"`
}

func (s *Service) Review(c Review, actor string) bool {
	if c.Generation != s.generation || !digest.MatchString(c.Operation) || !c.AcceptRisk || actor == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ok := false
	err := s.locked(func(j *journal) bool {
		now := time.Now().UTC()
		for i := range j.Rows {
			x := &j.Rows[i]
			if x.Key == c.Key && x.Changed.Equal(c.Changed) && (x.State == "unknown" || x.State == "failed") && x.Reviews < 2 && now.Before(x.Until) && now.After(x.Changed) {
				x.Reviews++
				x.State, x.Reason, x.Changed, x.Next, x.Attempts = "pending", "reviewed", now, time.Time{}, 0
				x.Operation, x.Reviewer = c.Operation, actor
				ok = true
				return true
			}
		}
		return false
	})
	return err == nil && ok
}
func (s *Service) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := View{Generation: s.generation, At: time.Now().UTC(), Problem: s.problem}
	for _, d := range s.config.Destinations {
		pin := s.pin(d)
		_, ok := d.secret(pin)
		sample := "Warning incident"
		if d.Kind == "report" {
			sample = "Operations report available"
		}
		v.Channels = append(v.Channels, Channel{d.ID, d.Kind, d.Channel, d.Recipient, pin, d.Enabled && ok && s.reviewed(d), s.payload(d.Kind, sample)})
	}
	if s.locked(func(j *journal) bool { v.Rows = j.Rows; v.Last = j.Last; return false }) != nil {
		v.Problem = "journal_unavailable"
	}
	return v
}
func (s *Service) run(ctx context.Context) string {
	now := time.Now().UTC()
	notices := s.source()
	candidates := map[string]Destination{}
	fresh := []Entry{}
	ready := map[string]bool{}
	for _, d := range s.config.Destinations {
		_, ok := d.secret(s.pin(d))
		ready[d.ID] = d.Enabled && ok && s.reviewed(d)
		for _, n := range notices {
			x, match := s.match(n, d, now)
			if !match {
				continue
			}
			if _, exists := candidates[x.Key]; exists {
				continue
			}
			fresh = append(fresh, x)
			candidates[x.Key] = d
		}
	}
	var claim Entry
	full := false
	e := s.locked(func(j *journal) bool {
		seen := map[string]bool{}
		kept := j.Rows[:0]
		changed := false
		for _, x := range j.Rows {
			if now.After(x.Until.Add(24 * time.Hour)) {
				changed = true
				continue
			}
			if x.State == "sending" && now.Sub(x.Changed) > 20*time.Second {
				x.State, x.Reason, x.Changed = "unknown", "restart", now
				changed = true
			}
			if x.State == "pending" {
				d, ok := candidates[x.Key]
				if !ok || !ready[d.ID] || now.Before(x.Changed) {
					x.State, x.Reason, x.Changed, x.Next = "suppressed", "revoked_or_expired", now, time.Time{}
					changed = true
				}
			}
			kept = append(kept, x)
			seen[x.Key] = true
		}
		j.Rows = kept
		for _, x := range fresh {
			if seen[x.Key] {
				continue
			}
			if len(j.Rows) >= 512 {
				for i, old := range j.Rows {
					if !now.Before(old.Until) && old.State != "sending" {
						j.Rows = append(j.Rows[:i], j.Rows[i+1:]...)
						break
					}
				}
			}
			if len(j.Rows) >= 512 {
				full = true
				break
			}
			if !ready[x.Destination] {
				x.State, x.Reason = "suppressed", "disabled_or_unapproved"
			}
			j.Rows = append(j.Rows, x)
			changed = true
		}
		for i := range j.Rows {
			x := &j.Rows[i]
			if x.State == "pending" && j.Cooldown[x.Destination].After(x.Next) {
				x.Next = j.Cooldown[x.Destination]
				changed = true
			}
			if x.State != "pending" || x.Next.After(now) {
				continue
			}
			x.Attempts++
			x.State, x.Reason, x.Changed, x.Next = "sending", "claimed", now, time.Time{}
			claim = *x
			return true
		}
		return changed
	})
	if e != nil {
		return "journal_unavailable"
	}
	if claim.Key != "" {
		out := s.dispatch(ctx, candidates[claim.Key], claim)
		e = s.locked(func(j *journal) bool {
			for i := range j.Rows {
				x := &j.Rows[i]
				if x.Key != claim.Key || x.State != "sending" {
					continue
				}
				x.State, x.Reason, x.Changed = out.state, out.reason, time.Now().UTC()
				if out.state == "pending" {
					x.Next = x.Changed.Add(time.Duration(max(out.delay, 15<<min(x.Attempts, 5))) * time.Second)
					if out.reason == "rate_limited" {
						if j.Cooldown == nil {
							j.Cooldown = make(map[string]time.Time)
						}
						for id, until := range j.Cooldown {
							if _, active := ready[id]; !active || !until.After(x.Changed) {
								delete(j.Cooldown, id)
							}
						}
						j.Cooldown[x.Destination] = x.Next
					}
					if x.Attempts >= 4 || !x.Next.Before(x.Until) {
						x.State, x.Reason, x.Next = "failed", "retry_limit", time.Time{}
					}
				}
				if x.State == "accepted" {
					if len(j.Last) >= 32 {
						for id := range j.Last {
							if _, active := ready[id]; !active {
								delete(j.Last, id)
							}
						}
					}
					j.Last[x.Destination] = x.Changed
				}
				return true
			}
			return false
		})
		if e != nil {
			return "receipt_unavailable"
		}
	}
	if full {
		return "outbox_full"
	}
	return ""
}
func (s *Service) Run(ctx context.Context) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problem = s.run(ctx)
	return s.problem
}
func (s *Service) dispatch(ctx context.Context, d Destination, x Entry) outcome {
	suppressed := outcome{"suppressed", "no_longer_authorized", 0}
	if !d.Enabled || !s.reviewed(d) || !s.current(ctx) || ctx.Err() != nil {
		return suppressed
	}
	for _, n := range s.source() {
		live, ok := s.match(n, d, time.Now().UTC())
		if !ok || live.Key != x.Key || live.Payload != x.Payload {
			continue
		}
		secret, ok := d.secret(s.pin(d))
		if !ok || ctx.Err() != nil {
			return suppressed
		}
		return d.send(ctx, x.Key, secret, live.Payload)
	}
	return suppressed
}
