package incussetup

import (
	"bytes"
	"errors"
)

var errBridgeDPKGTriggerCandidate = errors.New("dpkg trigger candidate unavailable")

// bridgeDPKGTriggerCandidate is a composition of syntax-only observations.
// Its package row is not an authenticated dpkg state or permission to apply.
type bridgeDPKGTriggerCandidate struct {
	packageRow bridgeDPKGStatusRow
}

// inspectBridgeDPKGTriggerCandidate requires exact complete bytes of the
// native status database and triggers/Unincorp under separate reviewed
// acquisition. Nil Unincorp is missing input, not an observed empty file.
// Empty updates/ alone cannot establish that triggers have no queued work.
//
// dpkg 1.22.22 serializes deferred trigger mutations with triggers/Lock,
// independently of the frontend and status locks. Before using this
// candidate, a future caller must establish all exact path, host and lock
// bindings within one scope. Maintaining that scope through any later
// handoff is a separate design: a dpkg child may need the same trigger lock.
// This function cannot hold, release, verify or transfer any real lock.
func inspectBridgeDPKGTriggerCandidate(status []byte, nativeArchitecture string, unincorp []byte) (bridgeDPKGTriggerCandidate, error) {
	if unincorp == nil || len(unincorp) != 0 {
		return bridgeDPKGTriggerCandidate{}, errBridgeDPKGTriggerCandidate
	}
	row, err := classifyCompleteBridgeDPKGStatus(status, nativeArchitecture)
	if err != nil {
		return bridgeDPKGTriggerCandidate{}, errBridgeDPKGTriggerCandidate
	}
	for len(status) > 0 {
		line, rest, _ := bytes.Cut(status, []byte{'\n'})
		status = rest
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		// The full parser already establishes qualified syntax. Inspect
		// only the headers now, not descriptions or continuation text.
		key, value, _ := bytes.Cut(line, []byte{':'})
		if bytes.EqualFold(key, []byte("Triggers-Pending")) || bytes.EqualFold(key, []byte("Triggers-Awaited")) ||
			(bytes.Equal(key, []byte("Status")) && (bytes.HasSuffix(value, []byte(" triggers-pending")) ||
				bytes.HasSuffix(value, []byte(" triggers-awaited")))) {
			return bridgeDPKGTriggerCandidate{}, errBridgeDPKGTriggerCandidate
		}
	}
	return bridgeDPKGTriggerCandidate{packageRow: row}, nil
}
