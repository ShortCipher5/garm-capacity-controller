//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestProcPIDViewRequiresPositiveMatchingSelfPIDAndExactlyOneLevel(t *testing.T) {
	const same = "pos:\t0\nflags:\t02000002\nmnt_id:\t12\nino:\t45\nPid:\t48\nNSpid:\t48\n"
	for _, tc := range []struct {
		name, wire string
		want       bool
	}{
		{"same exact view", same, true},
		{"ancestor even if numeric self collides", strings.Replace(same, "NSpid:\t48", "NSpid:\t48\t48", 1), false},
		{"foreign", strings.ReplaceAll(same, ":\t48", ":\t0"), false},
		{"exited", strings.ReplaceAll(same, ":\t48", ":\t-1"), false},
		{"only PID", strings.TrimSuffix(same, "NSpid:\t48\n"), false},
		{"duplicate", same + "Pid:\t48\n", false},
		{"aliased duplicate", same + "pid:\t48\n", false},
		{"alias only", strings.Replace(same, "NSpid", "NSPID", 1), false},
		{"truncated", strings.TrimSuffix(same, "\n"), false},
		{"overflow", same + strings.Repeat("x", procPIDFDInfoLimit) + "\n", false},
		{"mismatched PID", strings.Replace(same, "Pid:\t48", "Pid:\t49", 1), false},
		{"noncanonical PID", strings.Replace(same, "Pid:\t48", "Pid:\t048", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exactProcPIDFDInfo([]byte(tc.wire), 48, true); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestProcPIDViewGuestPIDAcceptsOnlyExactFirstPositivePID(t *testing.T) {
	good := "Pid:\t91\nNSpid:\t91\t20\t1\n"
	if !exactProcPIDFDInfo([]byte(good), 91, false) || exactProcPIDFDInfo([]byte(good), 20, false) {
		t.Fatal("the selected PID view was not the first numeric PID")
	}
	for _, invalid := range []string{
		"Pid:\t91\nNSpid:\t0\t91\n", "Pid:\t91\nNSpid:\t91\t-1\n",
		"Pid:\t91\nNSpid:\t91\t2147483648\n", "Pid:\t91\nNSpid:\t91" + strings.Repeat("\t1", 32) + "\n",
		"Pid:\t91\nNSpid:\t91\t001\n", "Pid:\t91\nNSpid:\t91\t+1\n",
	} {
		if exactProcPIDFDInfo([]byte(invalid), 91, false) {
			t.Fatalf("invalid membership accepted: %q", invalid)
		}
	}
}

func TestProcPIDViewRejectsAbsentClosedAndNonProcRootsBeforeAnyPIDRead(t *testing.T) {
	dir := t.TempDir()
	root, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	closed, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for _, f := range []*os.File{nil, root, closed} {
		v, err := qualifyProcPIDView(context.Background(), f)
		if !errors.Is(err, ErrCapsule) || v.root != nil {
			t.Fatal("ordinary or invalid root became a qualified PID view")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v, err := qualifyProcPIDView(ctx, root); !errors.Is(err, ErrCapsule) || v.root != nil {
		t.Fatal("canceled probe yielded a qualified view")
	}
	var v qualifiedProcPIDView
	if v.matchesGuestPID(context.Background(), 10, 100) {
		t.Fatal("zero view resolved a guest")
	}
}
