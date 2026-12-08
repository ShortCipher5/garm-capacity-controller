//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync/atomic"
)

const bridgeDPKGWorkerResultMax = 1024

var errBridgeDPKGWorkerResult = errors.New("dpkg worker diagnostic result unavailable")

// Reviewed by the future supervisor before one exact request. Identifiers
// bind data, not host, process containment, dpkg exclusion, or apply authority.
type bridgeDPKGWorkerBinding struct {
	nonce, scopeSHA256, inputSHA256 string
}

func (b bridgeDPKGWorkerBinding) valid() bool {
	return bridgeCanonicalSHA256(b.nonce) && bridgeCanonicalSHA256(b.scopeSHA256) &&
		bridgeCanonicalSHA256(b.inputSHA256)
}

type bridgeDPKGWorkerWire struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	ScopeSHA256    string `json:"scope_sha256"`
	InputSHA256    string `json:"input_sha256"`
	StatusSHA256   string `json:"status_sha256"`
	PackageState   string `json:"package_state"`
	PackageVersion string `json:"package_version"`
}

func encodeBridgeDPKGWorkerResult(binding bridgeDPKGWorkerBinding, diagnostic bridgeDPKGWorkerCapture) ([]byte, error) {
	w := bridgeDPKGWorkerWire{
		Version: 1, Nonce: binding.nonce, ScopeSHA256: binding.scopeSHA256,
		InputSHA256: binding.inputSHA256, StatusSHA256: hex.EncodeToString(diagnostic.statusSHA256[:]),
		PackageVersion: diagnostic.packageRow.version,
	}
	switch diagnostic.packageRow.state {
	case bridgeDPKGInstalled:
		w.PackageState = "installed"
	case bridgeDPKGNotPresent:
		w.PackageState = "not-present"
	default:
		return nil, errBridgeDPKGWorkerResult
	}
	if _, ok := w.diagnostic(binding); !ok {
		return nil, errBridgeDPKGWorkerResult
	}
	return bridgeDPKGWorkerLine(w)
}

func (w bridgeDPKGWorkerWire) diagnostic(binding bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, bool) {
	var out bridgeDPKGWorkerCapture
	if w.Version != 1 || !binding.valid() || w.Nonce != binding.nonce ||
		w.ScopeSHA256 != binding.scopeSHA256 || w.InputSHA256 != binding.inputSHA256 ||
		!bridgeCanonicalSHA256(w.StatusSHA256) {
		return out, false
	}
	switch {
	case w.PackageState == "installed" && bridgeDebianVersion(w.PackageVersion):
		out.packageRow = bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: w.PackageVersion}
	case w.PackageState == "not-present" && w.PackageVersion == "":
		out.packageRow = bridgeDPKGStatusRow{state: bridgeDPKGNotPresent}
	default:
		return out, false
	}
	status, _ := hex.DecodeString(w.StatusSHA256) // validated above
	copy(out.statusSHA256[:], status)
	return out, true
}

func bridgeDPKGWorkerLine(w bridgeDPKGWorkerWire) ([]byte, error) {
	raw, err := json.Marshal(w)
	if err != nil || len(raw) >= bridgeDPKGWorkerResultMax {
		return nil, errBridgeDPKGWorkerResult
	}
	return append(raw, '\n'), nil
}

// Pending data, not an accepted diagnostic. The future supervisor owns the
// child's exact stdout pipe, cancellation/absolute deadline, and sole reaping.
type bridgeDPKGWorkerDrained struct {
	child      *os.Process
	binding    bridgeDPKGWorkerBinding
	diagnostic bridgeDPKGWorkerCapture
}

func drainBridgeDPKGWorkerResult(ctx context.Context, child *os.Process, exactStdout io.Reader, binding bridgeDPKGWorkerBinding) (bridgeDPKGWorkerDrained, error) {
	var none bridgeDPKGWorkerDrained
	if ctx == nil || ctx.Err() != nil || child == nil || child.Pid <= 0 || exactStdout == nil || !binding.valid() {
		return none, errBridgeDPKGWorkerResult
	}
	var buffer [bridgeDPKGWorkerResultMax + 1]byte
	end := 0
	for {
		n, err := exactStdout.Read(buffer[end:])
		if ctx.Err() != nil || n < 0 || n > len(buffer)-end || n == 0 && err == nil {
			return none, errBridgeDPKGWorkerResult
		}
		end += n
		if end > bridgeDPKGWorkerResultMax {
			return none, errBridgeDPKGWorkerResult
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return none, errBridgeDPKGWorkerResult
		}
	}
	raw := buffer[:end]
	var w bridgeDPKGWorkerWire
	if json.Unmarshal(raw, &w) != nil {
		return none, errBridgeDPKGWorkerResult
	}
	// Exact re-encoding rejects alternate JSON, duplicate or unknown keys,
	// leading/trailing data, and a missing LF, even on an otherwise valid object.
	canonical, err := bridgeDPKGWorkerLine(w)
	if err != nil || !bytes.Equal(canonical, raw) {
		return none, errBridgeDPKGWorkerResult
	}
	diagnostic, ok := w.diagnostic(binding)
	if !ok || ctx.Err() != nil {
		return none, errBridgeDPKGWorkerResult
	}
	return bridgeDPKGWorkerDrained{child: child, binding: binding, diagnostic: diagnostic}, nil
}

// Value copies share the same private, one-use receipt.
type bridgeDPKGWorkerExit struct {
	receipt *bridgeDPKGWorkerExitReceipt
}

type bridgeDPKGWorkerExitReceipt struct {
	child *os.Process
	state *os.ProcessState
	used  atomic.Bool
}

// The future supervisor calls this as the sole waiter of its own exact
// launched child. It can block: the outer worker containment and deadline,
// not this codec, must make progress or refuse before any later action.
// Do not substitute an externally obtained PID or ProcessState.
func reapBridgeDPKGWorkerResultChild(child *os.Process) (*bridgeDPKGWorkerExit, error) {
	if child == nil || child.Pid <= 0 {
		return nil, errBridgeDPKGWorkerResult
	}
	pid := child.Pid
	state, err := child.Wait()
	if err != nil || state == nil || state.Pid() != pid || !state.Success() {
		return nil, errBridgeDPKGWorkerResult
	}
	return &bridgeDPKGWorkerExit{receipt: &bridgeDPKGWorkerExitReceipt{child: child, state: state}}, nil
}

// Accept exactly once, only for the same child and independently reviewed
// request. Neither output data nor process success proves package authority.
func acceptBridgeDPKGWorkerResult(ctx context.Context, drained bridgeDPKGWorkerDrained, exit *bridgeDPKGWorkerExit, binding bridgeDPKGWorkerBinding) (bridgeDPKGWorkerCapture, error) {
	if exit == nil || exit.receipt == nil {
		return bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerResult
	}
	receipt := exit.receipt
	if !receipt.used.CompareAndSwap(false, true) || receipt.child == nil ||
		receipt.state == nil || !receipt.state.Success() || receipt.state.Pid() != receipt.child.Pid ||
		drained.child != receipt.child || drained.binding != binding || !binding.valid() || ctx == nil || ctx.Err() != nil {
		return bridgeDPKGWorkerCapture{}, errBridgeDPKGWorkerResult
	}
	return drained.diagnostic, nil
}
