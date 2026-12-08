//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func bridgeWorkerWireFixtures() (bridgeDPKGWorkerBinding, bridgeDPKGWorkerCapture) {
	return bridgeDPKGWorkerBinding{nonce: strings.Repeat("a", 64), scopeSHA256: strings.Repeat("b", 64), inputSHA256: strings.Repeat("c", 64)},
		bridgeDPKGWorkerCapture{statusSHA256: sha256.Sum256([]byte("synthetic status")),
			packageRow: bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: "2.91-1"}}
}

func TestBridgeDPKGWorkerResultCanonicalRoundTripStillPending(t *testing.T) {
	ctx := context.Background()
	b, c := bridgeWorkerWireFixtures()
	// These process values only label framing fixtures; tests never signal
	// or wait on a fabricated PID, and never forge a successful exit receipt.
	child := &os.Process{Pid: 42}
	for _, row := range []bridgeDPKGStatusRow{c.packageRow, {state: bridgeDPKGNotPresent}} {
		c.packageRow = row
		raw, err := encodeBridgeDPKGWorkerResult(b, c)
		if err != nil || len(raw) > bridgeDPKGWorkerResultMax || !bytes.HasSuffix(raw, []byte{'\n'}) {
			t.Fatalf("invalid encoded worker line: %q, %v", raw, err)
		}
		pending, err := drainBridgeDPKGWorkerResult(ctx, child, bytes.NewReader(raw), b)
		if err != nil || pending.diagnostic != c || pending.binding != b || pending.child != child {
			t.Fatalf("canonical result did not decode: %+v, %v", pending, err)
		}
		if got, err := acceptBridgeDPKGWorkerResult(ctx, pending, nil, b); !errors.Is(err, errBridgeDPKGWorkerResult) ||
			got != (bridgeDPKGWorkerCapture{}) {
			t.Fatalf("pure bytes were accepted without real reaping: %+v, %v", got, err)
		}
	}
}

type bridgeWorkerTestReader func([]byte) (int, error)

func (f bridgeWorkerTestReader) Read(p []byte) (int, error) { return f(p) }

func TestBridgeDPKGWorkerResultRefusesUnboundedOrNoncanonicalWire(t *testing.T) {
	ctx := context.Background()
	b, c := bridgeWorkerWireFixtures()
	child := &os.Process{Pid: 42}
	raw, err := encodeBridgeDPKGWorkerResult(b, c)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(a, b string) []byte { return []byte(strings.Replace(string(raw), a, b, 1)) }
	wire := map[string][]byte{
		"truncated":            raw[:len(raw)-2],
		"missing LF":           raw[:len(raw)-1],
		"extra LF":             append(bytes.Clone(raw), '\n'),
		"second record":        append(bytes.Clone(raw), raw...),
		"oversize":             append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, bridgeDPKGWorkerResultMax)...),
		"duplicate":            replace(`"version":1,`, `"version":1,"version":1,`),
		"unknown":              replace(`"version":1,`, `"version":1,"debug":"secret",`),
		"wrong nonce":          replace(b.nonce, strings.Repeat("d", 64)),
		"wrong scope":          replace(b.scopeSHA256, strings.Repeat("d", 64)),
		"wrong reviewed input": replace(b.inputSHA256, strings.Repeat("d", 64)),
		"whitespace":           replace(`"version":1`, `"version": 1`),
		"unsafe state":         replace(`"installed"`, `"ready"`),
		"unsafe version":       replace(`"2.91-1"`, `"2.91-1\\n"`),
	}
	for name, data := range wire {
		t.Run(name, func(t *testing.T) {
			if got, err := drainBridgeDPKGWorkerResult(ctx, child, bytes.NewReader(data), b); !errors.Is(err, errBridgeDPKGWorkerResult) || got != (bridgeDPKGWorkerDrained{}) {
				t.Fatalf("invalid wire accepted: %+v, %v", got, err)
			}
		})
	}
	noEOF := io.MultiReader(bytes.NewReader(raw), bridgeWorkerTestReader(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }))
	zeroReader := bridgeWorkerTestReader(func([]byte) (int, error) { return 0, nil })
	for _, incomplete := range []io.Reader{noEOF, zeroReader} {
		if got, err := drainBridgeDPKGWorkerResult(ctx, child, incomplete, b); !errors.Is(err, errBridgeDPKGWorkerResult) || got != (bridgeDPKGWorkerDrained{}) {
			t.Fatalf("missing clean EOF was accepted: %+v, %v", got, err)
		}
	}
}

func TestBridgeDPKGWorkerResultCannotAcceptMissingExactExitOrInvalidDiagnostic(t *testing.T) {
	b, c := bridgeWorkerWireFixtures()
	ctx := context.Background()
	child := &os.Process{Pid: 42}
	c.packageRow = bridgeDPKGStatusRow{state: bridgeDPKGNotPresent, version: "2.91-1"}
	if raw, err := encodeBridgeDPKGWorkerResult(b, c); !errors.Is(err, errBridgeDPKGWorkerResult) || raw != nil {
		t.Fatalf("invalid diagnostic became wire bytes: %q, %v", raw, err)
	}
	if exit, err := reapBridgeDPKGWorkerResultChild(nil); !errors.Is(err, errBridgeDPKGWorkerResult) || exit != nil {
		t.Fatalf("absent child became exit evidence: %+v, %v", exit, err)
	}
	notReaped := &bridgeDPKGWorkerExit{receipt: &bridgeDPKGWorkerExitReceipt{child: child}}
	pending := bridgeDPKGWorkerDrained{child: child, binding: b, diagnostic: c}
	for range 2 {
		if got, err := acceptBridgeDPKGWorkerResult(ctx, pending, notReaped, b); !errors.Is(err, errBridgeDPKGWorkerResult) ||
			got != (bridgeDPKGWorkerCapture{}) || !notReaped.receipt.used.Load() {
			t.Fatalf("absent exact exit did not burn refused receipt: %+v, %v", got, err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := drainBridgeDPKGWorkerResult(ctx, child, bytes.NewReader(nil), b); !errors.Is(err, errBridgeDPKGWorkerResult) ||
		got != (bridgeDPKGWorkerDrained{}) {
		t.Fatalf("canceled scope drained: %+v, %v", got, err)
	}
}

func TestBridgeDPKGWorkerExitAliases(t *testing.T) {
	const fixture = "GARM_DPKG_WORKER_EXIT_ALIAS_FIXTURE"
	b, expected := bridgeWorkerWireFixtures()
	if os.Getenv(fixture) == "1" {
		raw, err := encodeBridgeDPKGWorkerResult(b, expected)
		if err != nil {
			os.Exit(2)
		}
		if _, err := os.Stdout.Write(raw); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}

	for _, mismatch := range []bool{false, true} {
		name := "consumed by valid alias"
		if mismatch {
			name = "mismatch burns all aliases"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			deadline, _ := ctx.Deadline()
			if err := read.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			child, err := os.StartProcess(executable, []string{executable, "-test.run=^TestBridgeDPKGWorkerExitAliases$"}, &os.ProcAttr{
				Env: []string{fixture + "=1"}, Files: []*os.File{os.Stdin, write, os.Stderr},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = child.Kill(); _, _ = child.Wait() }()
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			pending, err := drainBridgeDPKGWorkerResult(ctx, child, read, b)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := reapBridgeDPKGWorkerResultChild(child)
			if err != nil {
				t.Fatal(err)
			}
			alias := *receipt
			secondAlias := alias
			first := b
			if mismatch {
				first.nonce = strings.Repeat("d", 64)
			}
			got, err := acceptBridgeDPKGWorkerResult(ctx, pending, &alias, first)
			if mismatch {
				if !errors.Is(err, errBridgeDPKGWorkerResult) || got != (bridgeDPKGWorkerCapture{}) {
					t.Fatalf("mismatched alias accepted: %+v, %v", got, err)
				}
			} else if err != nil || got != expected {
				t.Fatalf("valid alias rejected: %+v, %v", got, err)
			}
			for _, remaining := range []*bridgeDPKGWorkerExit{receipt, &secondAlias} {
				if got, err := acceptBridgeDPKGWorkerResult(ctx, pending, remaining, b); !errors.Is(err, errBridgeDPKGWorkerResult) || got != (bridgeDPKGWorkerCapture{}) {
					t.Fatalf("copied receipt could be reused: %+v, %v", got, err)
				}
			}
		})
	}
}
