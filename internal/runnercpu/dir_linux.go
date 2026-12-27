package runnercpu

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"path/filepath"
	"regexp"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"golang.org/x/sys/unix"
)

// systemd-nspawn --machine=dir-<28 hex> creates a transient machine scope.
// Accept only that namespace in a separately enrolled, exclusive slice.
var dirScope = regexp.MustCompile(`^machine-dir(\\x2d|-)[a-f0-9]{28}\.scope$`)

func (a Approval) validLayout() bool {
	if len(a.DIR) == 0 {
		return len(a.Services) > 0 && len(a.Services) <= 256
	}
	return len(a.Services) == 0 && pressurepolicy.ValidDIR(a.DIR, a.Boundary) && a.Floor >= int64(len(a.DIR))*10
}

func serviceDigest(services map[string]uint64) string {
	raw, _ := json.Marshal(services)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (a Approval) layout() string {
	if len(a.DIR) == 0 {
		return serviceDigest(a.Services)
	}
	pins := append([]pressurepolicy.DIRSlice(nil), a.DIR...)
	for i := range pins {
		pins[i].Weight = 0
	}
	raw, _ := json.Marshal(pins)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// A DIR lane owns its own device-fenced top-level slice. Never move or
// reparent it. Split every aggregate quota monotonically, including remainder.
type lanes []boundary

func share(total int64, n, i int) int64 {
	return (total + int64(n-1-i)) / int64(n)
}

func (a Approval) lanes() lanes {
	out := make(lanes, len(a.DIR))
	for i, p := range a.DIR {
		out[i] = kernel{Approval: Approval{Boundary: p.Inode, Floor: share(a.Floor, len(out), i), Ceiling: a.Ceiling}, slice: p.Name}
	}
	return out
}

func (l lanes) inspect(rows []Reading) (Reading, error) {
	var total Reading
	if len(rows) != len(l) {
		return Reading{}, ErrBoundary
	}
	for i, b := range l {
		r, err := b.read()
		if err != nil || r.Limit < 10 || r.Limit > 4096000 || r.Usage < 0 || r.Throttled < 0 || math.MaxInt64-total.Usage < r.Usage || math.MaxInt64-total.Throttled < r.Throttled {
			return Reading{}, ErrBoundary
		}
		rows[i] = r
		total.Limit += r.Limit
		total.Usage += r.Usage
		total.Throttled += r.Throttled
	}
	return total, nil
}
func (l lanes) read() (Reading, error) {
	rows := make([]Reading, len(l))
	total, err := l.inspect(rows)
	if err != nil {
		return Reading{}, err
	}
	for i, r := range rows {
		v := r.Limit
		if v != share(total.Limit, len(l), i) {
			return Reading{}, ErrBoundary
		}
	}
	return total, nil
}
func (l lanes) write(from, to int64) error {
	for i, b := range l {
		old, next := share(from, len(l), i), share(to, len(l), i)
		if old != next {
			if err := b.write(old, next); err != nil {
				return err
			}
		}
	}
	return nil
}

// Crash recovery accepts only either side of the exact fsynced intent at
// each pin. Finish reductions and roll back increases before a fresh sample.
func (a Approval) reconcile(l lanes, j *journal, save func(journal) error) error {
	if j.Pending == 0 {
		return nil
	}
	if j.Boot != a.Boot || j.Boundary != a.Boundary || j.Layout != a.layout() || len(a.DIR) != len(l) || min(j.Applied, j.Pending) < a.Floor || max(j.Applied, j.Pending) > a.Ceiling {
		return ErrBoundary
	}
	if len(j.Intent) > 0 || len(j.Shares) > 0 {
		return a.recoverShares(l, j, save)
	}
	prior := make([]int64, len(l))
	target := min(j.Pending, j.Applied)
	for i, b := range l {
		r, err := b.read()
		if err != nil || r.Limit != share(j.Applied, len(l), i) && r.Limit != share(j.Pending, len(l), i) {
			return ErrBoundary
		}
		prior[i] = r.Limit
	}
	for i, b := range l {
		if next := share(target, len(l), i); prior[i] != next {
			if err := b.write(prior[i], next); err != nil {
				return err
			}
		}
	}
	if r, err := l.read(); err != nil || r.Limit != target {
		return ErrBoundary
	}
	j.Applied, j.Pending = target, 0
	return save(*j)
}

// CheckCapsule joins the actual nspawn scope from the independently
// authenticated guardian to the inventory boundary. This is read-only and
// must never become a dependency of STOP, DELETE or release.
func CheckCapsule(bootID, pool, scope string, admission bool) bool {
	sum := sha256.Sum256([]byte(bootID))
	r := ReadReport(hex.EncodeToString(sum[:]))
	if r == nil || admission && r.Limited || !dirScope.MatchString(filepath.Base(scope)) {
		return false
	}
	name := filepath.Base(filepath.Dir(scope))
	if scope != "/sys/fs/cgroup/"+name+"/"+filepath.Base(scope) || !r.CoversDIR(pool, name) {
		return false
	}
	for _, pin := range r.DIR {
		if pin.Name != name {
			continue
		}
		k := kernel{Approval: Approval{Boundary: pin.Inode}, slice: name}
		f, err := k.open()
		if err != nil {
			return false
		}
		defer f.Close()
		var st unix.Stat_t
		return unix.Fstatat(int(f.Fd()), filepath.Base(scope), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	return false
}
