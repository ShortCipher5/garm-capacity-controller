//go:build linux

package managedgarm

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestPostTerminalRenewalCannotSubstituteHistoricalWriter(t *testing.T) {
	_, old, w := successorFixture(t)
	h := strings.Repeat("a", 64)
	if !pausedWriterMatches(w, old) {
		t.Fatal("original paused proof must remain usable for original transition")
	}
	for _, mutate := range []func(*enrolledObservation){
		func(o *enrolledObservation) { o.PostTerminalRenewalSHA256 = h },
		func(o *enrolledObservation) { o.EffectivePausedWriterSHA256 = h },
		func(o *enrolledObservation) { o.EffectivePausedWriterBinding = o.PausedWriterBinding },
		func(o *enrolledObservation) {
			o.PostTerminalRenewalSHA256 = h
			o.EffectivePausedWriterSHA256 = o.PausedWriterSHA256
			o.EffectivePausedWriterBinding = o.PausedWriterBinding
		},
	} {
		next := old
		mutate(&next)
		if pausedWriterMatches(w, next) {
			t.Fatal("accepted original proof masquerading as renewal")
		}
		if _, _, ok := restartReviewTimes(next, time.Now().UTC()); ok {
			t.Fatal("accepted renewal without fresh restart")
		}
	}
	if w.Prospective == nil {
		t.Fatal("fixture lacks prospective proof")
	}
	w.Prospective.PostTerminalRenewal = &admission.DIRRenewalReceipt{}
	if pausedWriterMatches(w, old) {
		t.Fatal("accepted renewed receipt without explicit plan pin")
	}
}

func TestPostTerminalHistoryCannotRegressOrChangePin(t *testing.T) {
	old := enrolledObservation{PausedWriterSHA256: strings.Repeat("1", 64)}
	next := old
	next.PostTerminalRenewalSHA256 = strings.Repeat("2", 64)
	next.EffectivePausedWriterSHA256 = strings.Repeat("3", 64)
	next.EffectivePausedWriterBinding = "reviewed binding"
	if !postTerminalHistoryCompatible(old, next) || !postTerminalHistoryCompatible(next, next) {
		t.Fatal("expected one-way transition")
	}
	for _, change := range []func(*enrolledObservation){
		func(o *enrolledObservation) { o.PostTerminalRenewalSHA256 = strings.Repeat("4", 64) },
		func(o *enrolledObservation) { o.EffectivePausedWriterSHA256 = strings.Repeat("4", 64) },
		func(o *enrolledObservation) { o.EffectivePausedWriterBinding = "changed" },
	} {
		v := next
		change(&v)
		if postTerminalHistoryCompatible(next, v) || samePostTerminalObservation(next, v) {
			t.Fatal("changed transition accepted")
		}
	}
	if postTerminalHistoryCompatible(next, old) {
		t.Fatal("renewal regressed to original generation")
	}
	raw, e := json.Marshal(old)
	if e != nil || strings.Contains(string(raw), "PostTerminalRenewal") || strings.Contains(string(raw), "EffectivePausedWriter") {
		t.Fatal("historic receipt JSON changed")
	}
}

func TestPostTerminalStoppedDockerCustody(t *testing.T) {
	now := time.Now().UTC()
	zero := 0
	empty := ""
	id := strings.Repeat("1", 64)
	image := "sha256:" + strings.Repeat("2", 64)
	var state restartLifecycleState
	state.ID = id
	state.Image = image
	state.RestartCount = &zero
	state.State.Status = "exited"
	state.State.Error = &empty
	state.State.StartedAt = now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	state.State.FinishedAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
	d := successorFullDefinition{HostConfig: map[string]json.RawMessage{"RestartPolicy": json.RawMessage(`{"Name":"no","MaximumRetryCount":0}`), "AutoRemove": json.RawMessage(`false`)}}
	if !validPostTerminalStoppedContainer(state, d, id, image, now) {
		t.Fatal("exact stopped custody refused")
	}
	for _, m := range []func(*restartLifecycleState){func(s *restartLifecycleState) { s.State.Pid = 1 }, func(s *restartLifecycleState) { s.State.Running = true }, func(s *restartLifecycleState) { s.State.Restarting = true }, func(s *restartLifecycleState) { s.State.Error = nil }, func(s *restartLifecycleState) { x := 1; s.RestartCount = &x }, func(s *restartLifecycleState) { s.State.FinishedAt = now.Add(time.Hour).Format(time.RFC3339Nano) }} {
		c := state
		m(&c)
		if validPostTerminalStoppedContainer(c, d, id, image, now) {
			t.Fatal("unsafe stopped state accepted")
		}
	}
	d.HostConfig["RestartPolicy"] = json.RawMessage(`{"Name":"always","MaximumRetryCount":0}`)
	if validPostTerminalStoppedContainer(state, d, id, image, now) {
		t.Fatal("unexpected autostart policy accepted")
	}
}
