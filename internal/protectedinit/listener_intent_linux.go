//go:build linux

package protectedinit

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"golang.org/x/sys/unix"
)

const ListenerLaunchIntentFile = "listener-launch-intent.json"
const listenerLaunchIntentVersion = "protected-listener-launch-intent/v1"

// ListenerLaunchIntent is the exact nonsecret identity and the local time
// at which protected PID1 was prepared to spawn its one listener. It is
// written once after layout/hash verification, before any start is attempted.
// It proves no exec success, accepted assignment, worker lifetime or job
// exclusivity. It is not permission to acquire, release or sample a runner.
type ListenerLaunchIntent struct {
	Version        string    `json:"version"`
	ResourceID     string    `json:"resource_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	RunnerAgentID  int64     `json:"runner_agent_id"`
	ObservedAt     time.Time `json:"observed_at"`
}

// DecodeListenerLaunchIntent decodes bytes, not authority. An independent
// owner must read only the exact protected path and bracket its source by the
// original native incarnation, identity, epoch and manifest; cache, guest
// caller bytes and a name-based lookup must never stand in for such a read.
func DecodeListenerLaunchIntent(raw []byte) (ListenerLaunchIntent, error) {
	var r ListenerLaunchIntent
	if len(raw) == 0 || len(raw) > 512 || json.Unmarshal(raw, &r) != nil {
		return ListenerLaunchIntent{}, ErrRefused
	}
	canonical, err := encodeListenerLaunchIntent(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ListenerLaunchIntent{}, ErrRefused
	}
	return r, nil
}

func encodeListenerLaunchIntent(r ListenerLaunchIntent) ([]byte, error) {
	if r.Version != listenerLaunchIntentVersion || !intentResourceID(r.ResourceID) ||
		!protectedboot.ValidHash(r.ManifestSHA256) || r.ManifestSHA256 == strings.Repeat("0", 64) ||
		r.RunnerAgentID <= 0 || r.ObservedAt.IsZero() {
		return nil, ErrRefused
	}
	r.ObservedAt = r.ObservedAt.UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return nil, ErrRefused
	}
	return append(b, '\n'), nil
}

func intentResourceID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if b != '-' {
				return false
			}
		} else if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// preparedRunnerID uses the same strict JIT parser as protected layout.
// Requiring a single positive numeric ID prevents a permissive/unbound
// bootstrap identity from later becoming telemetry evidence.
func preparedRunnerID(jit []byte, name string) (int64, error) {
	files, err := decodeJIT(jit, name)
	if err != nil {
		return 0, ErrRefused
	}
	var r struct {
		AgentID int64 `json:"agentId"`
	}
	if json.Unmarshal(files[".runner"], &r) != nil || r.AgentID <= 0 {
		return 0, ErrRefused
	}
	return r.AgentID, nil
}

// writeListenerLaunchIntent is used only by root/PID1 against the private
// journal directory it just created. A partial write or an existing name is
// uncertainty, not a reason to retry the spawn.
func writeListenerLaunchIntent(journal string, r ListenerLaunchIntent) error {
	data, err := encodeListenerLaunchIntent(r)
	if err != nil {
		return err
	}
	fd, err := unix.Open(journal, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrRefused
	}
	dir := os.NewFile(uintptr(fd), "listener intent directory")
	defer dir.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return ErrRefused
	}
	created, err := unix.Openat(fd, ListenerLaunchIntentFile, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return ErrRefused
	}
	file := os.NewFile(uintptr(created), "listener launch intent")
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || dir.Sync() != nil {
		return ErrRefused
	}
	return nil
}
