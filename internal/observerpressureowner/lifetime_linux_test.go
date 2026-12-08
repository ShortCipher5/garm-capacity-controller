//go:build linux

package observerpressureowner

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestWatchLifetime(t *testing.T) {
	for _, trigger := range []string{"eof", "unexpected byte", "expiry", "parent"} {
		t.Run(trigger, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			parent, stop := context.WithCancel(context.Background())
			defer stop()
			expires := time.Now().Add(time.Minute)
			if trigger == "expiry" {
				expires = time.Now().Add(time.Second)
			}
			ctx, cancel, err := Watch(parent, r, expires)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			select {
			case <-ctx.Done():
				t.Fatal("healthy lifetime closed")
			default:
			}
			switch trigger {
			case "eof":
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			case "unexpected byte":
				if _, err := w.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			case "parent":
				stop()
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("lifetime remained active")
			}
		})
	}
}

func TestWatchInvalidLifetime(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now()
	for _, tc := range []struct {
		file *os.File
		end  time.Time
	}{
		{nil, now.Add(time.Minute)},
		{w, now.Add(time.Minute)},
		{r, now},
	} {
		ctx, cancel, err := Watch(context.Background(), tc.file, tc.end)
		if ctx != nil || cancel != nil || err != ErrLifetime {
			t.Fatal("bad lifetime accepted")
		}
	}
}
