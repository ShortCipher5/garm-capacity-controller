//go:build linux

package main

import (
	"context"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
	"testing"
	"testing/synctest"
	"time"
)

func TestObserverPressureHistoryOwnerNoSamplePruneAndWithdrawal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		epoch, revoke := context.WithCancel(t.Context())
		defer revoke()
		stop, cancel := context.WithCancel(t.Context())
		defer cancel()
		store, err := hostpressurehistory.New(1, 120)
		if err != nil {
			t.Fatal(err)
		}
		scope := hostpressurehistory.Scope{Host: "host-a", Enrollment: "enrolled-a"}
		reader, err := hostpressurehistory.NewScopedReader(store, scope)
		if err != nil {
			t.Fatal(err)
		}
		binding := hostpressurehistory.ActiveBinding{Scope: scope, Generation: 17, Recorder: reader}
		count := 0
		src := &observerPressureSources{runtime: &observerPressureRuntime{hosts: []string{scope.Host}}, history: store, historyLookups: map[string]hostpressurehistory.ActiveLookup{scope.Host: func(_ context.Context, h string) (hostpressurehistory.ActiveBinding, error) {
			count++
			return binding, nil
		}}}
		for _, bad := range []context.Context{nil, context.Background()} {
			if _, e := newObserverPressureHistoryOwner(src, bad, time.Now().Add(time.Hour), time.Second); e == nil {
				t.Fatal("accepted missing lifetime")
			}
		}
		o, err := newObserverPressureHistoryOwner(src, epoch, time.Now().Add(time.Hour), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		rejected := func(host string) {
			t.Helper()
			if _, e := o.lookup(t.Context(), host); !errors.Is(e, hostpressurehistory.ErrInactive) {
				t.Fatal("exposed inactive host", host, e)
			}
		}
		rejected(scope.Host)
		o.runHistory(context.Background())
		rejected(scope.Host)
		go o.runHistory(stop)
		synctest.Wait()
		rejected("other")
		if b, e := o.lookup(t.Context(), scope.Host); e != nil || b != binding || count != 1 {
			t.Fatal("bad directory", b, e, count)
		}
		obs := hostpressurehistory.Observation{ObservedAt: time.Now(), BootID: "boot-a"}
		if e := store.Record(scope, obs); e != nil {
			t.Fatal(e)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if rows, e := store.Recent(scope, time.Time{}, 120); e != nil || len(rows) != 0 {
			t.Fatal("unread stale data survived without samples", rows, e)
		}
		if e := store.Record(scope, obs); !errors.Is(e, hostpressurehistory.ErrExpired) {
			t.Fatal("stale record replay", e)
		}
		revoke()
		rejected(scope.Host)
		synctest.Wait()
		go o.runHistory(stop)
		synctest.Wait()
		rejected(scope.Host)
		if count != 1 {
			t.Fatal("inactive reads reached roster", count)
		}
	})
}
