//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWaitNativeRecoveryWitnessNoMutationOnTimeoutExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fresh.json")
	start := time.Now()
	if e := waitNativeRecoveryWitness(context.Background(), path, start.Add(30*time.Millisecond), func(time.Time) bool { return true }); e == nil || time.Since(start) < 20*time.Millisecond {
		t.Fatal("missing witness did not time out")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("wait created witness")
	}
	if e := waitNativeRecoveryWitness(context.Background(), path, time.Now().Add(time.Second), func(time.Time) bool { return false }); e == nil {
		t.Fatal("expired authorization resumed")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("expired wait created witness")
	}
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if e := waitNativeRecoveryWitness(context.Background(), path, time.Now().Add(time.Second), func(time.Time) bool { return true }); e == nil {
		t.Fatal("nonregular witness allowed")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte("test-only"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := waitNativeRecoveryWitness(context.Background(), path, time.Now().Add(time.Second), func(time.Time) bool { return true }); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "test-only" {
		t.Fatal("wait mutated file")
	}
}
