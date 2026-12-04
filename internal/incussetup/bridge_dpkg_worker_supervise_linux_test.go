//go:build linux && go1.26

package incussetup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestBridgeDPKGWorkerCompletionFixture(t *testing.T) {
	const fixture = "GARM_DPKG_WORKER_COMPLETION_FIXTURE"
	binding, expected := bridgeWorkerWireFixtures()
	if mode := os.Getenv(fixture); mode != "" {
		raw, err := encodeBridgeDPKGWorkerResult(binding, expected)
		if err != nil {
			os.Exit(7)
		}
		switch mode {
		case "ok", "nonzero", "eof-before-exit":
			if _, err = os.Stdout.Write(raw); err != nil {
				os.Exit(8)
			}
		case "malformed":
			if _, err = fmt.Fprintln(os.Stdout, "{}"); err != nil {
				os.Exit(8)
			}
		case "writer-stalls":
			time.Sleep(5 * time.Second)
			os.Exit(9)
		default:
			os.Exit(10)
		}
		switch mode {
		case "nonzero":
			os.Exit(11)
		case "eof-before-exit":
			if os.Stdout.Close() != nil {
				os.Exit(12)
			}
			time.Sleep(5 * time.Second)
		}
		os.Exit(0)
	}

	cases := []struct {
		name, mode   string
		cancellation bool
		expired      bool
		wantSuccess  bool
		wantTerminal bool
	}{
		{name: "complete", mode: "ok", wantSuccess: true},
		{name: "nonzero exit after valid EOF", mode: "nonzero", wantTerminal: true},
		{name: "eof without timely exit", mode: "eof-before-exit", wantTerminal: true},
		{name: "stalled writer", mode: "writer-stalls", wantTerminal: true},
		{name: "parent canceled", mode: "writer-stalls", cancellation: true, wantTerminal: true},
		{name: "expired before handoff", mode: "writer-stalls", expired: true, wantTerminal: true},
		{name: "malformed", mode: "malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			handedOff := false
			defer func() {
				if !handedOff {
					_ = read.Close()
				}
				_ = write.Close()
			}()
			budget := 4 * time.Second
			if tc.mode == "writer-stalls" || tc.mode == "eof-before-exit" {
				budget = 250 * time.Millisecond
			}
			deadline := time.Now().Add(budget)
			if tc.expired {
				deadline = time.Now().Add(-time.Second)
			}
			child, err := os.StartProcess(executable, []string{executable, "-test.run=^TestBridgeDPKGWorkerCompletionFixture$"}, &os.ProcAttr{
				Env: []string{fixture + "=" + tc.mode, "GORACE=atexit_sleep_ms=0"}, Files: []*os.File{os.Stdin, write, os.Stderr},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if !handedOff {
					_ = child.Kill()
					_, _ = child.Wait()
				}
			}()
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			if err := child.WithHandle(func(uintptr) {}); err != nil {
				t.Skip("kernel or process sandbox lacks pidfd support")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancellation {
				deadline = time.Now().Add(4 * time.Second)
				timer := time.AfterFunc(50*time.Millisecond, cancel)
				defer timer.Stop()
			}
			scope := ownBridgeDPKGWorkerCompletion(child, read, binding)
			alias := scope
			handedOff = true
			start := time.Now()
			got, err := scope.finish(ctx, deadline)
			if tc.wantSuccess {
				if err != nil || got != expected {
					t.Fatalf("exact diagnostic rejected: %+v, %v", got, err)
				}
			} else if err == nil || got != (bridgeDPKGWorkerCapture{}) || tc.wantTerminal && !errors.Is(err, errBridgeDPKGWorkerCleanupUnconfirmed) {
				t.Fatalf("incorrect refusal: %+v, %v", got, err)
			}
			if (tc.mode == "writer-stalls" || tc.mode == "eof-before-exit") && time.Since(start) >= 2*time.Second {
				t.Fatalf("held pipe or wait extended the deadline: %v", time.Since(start))
			}
			if got, err := alias.finish(context.Background(), time.Now().Add(time.Second)); !errors.Is(err, errBridgeDPKGWorkerResult) || got != (bridgeDPKGWorkerCapture{}) {
				t.Fatalf("completion alias could resume: %+v, %v", got, err)
			}
		})
	}
}
