package runnercpu

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"golang.org/x/sys/unix"
	"os"
	"reflect"
	"time"
)

func trustedDirectory(path string) bool {
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == 0 && st.Mode&0022 == 0
}

// Run has no network or controller mutation endpoint. Pin the local root
// approval, lock the state directory and stop on any unreviewed change.
func Run(ctx context.Context, collect func() (pressurepolicy.Counter, error)) error {
	if os.Geteuid() != 0 || !trustedDirectory(state) || !trustedDirectory("/etc/garm-capacity") {
		return ErrBoundary
	}
	lock, e := os.Open(state)
	if e != nil {
		return e
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrBoundary
	}
	defer os.Remove(report)
	var a Approval
	if load(approval, &a) != nil || !a.valid() {
		return ErrBoundary
	}
	var j journal
	path := state + "/history.json"
	if err := load(path, &j); err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(j.Samples) > 3200 || j.Boundary != 0 && (j.Applied <= 0 || len(j.Samples) == 0) {
		return ErrBoundary
	}
	save := func(v journal) error { return persist(path, v, 0600) }
	ticks := time.NewTicker(30 * time.Second)
	defer ticks.Stop()
	for {
		c, err := collect()
		if err != nil {
			return err
		}
		var current Approval
		if ctx.Err() != nil {
			return nil
		}
		if c.Boot != a.Boot || c.At > time.Now().UnixMilli() || time.Now().UnixMilli()-c.At > 5000 || load(approval, &current) != nil || !reflect.DeepEqual(a, current) {
			return ErrBoundary
		}
		var b boundary = kernel{Approval: a}
		if len(a.DIR) > 0 {
			lanes := a.lanes()
			if err := a.reconcile(lanes, &j, save); err != nil {
				return err
			}
			b = lanes
		}
		r, err := a.cycle(time.Now(), c, b, &j, save)
		if err != nil {
			return err
		}
		if err := persist(report, r, 0644); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticks.C:
		}
	}
}
