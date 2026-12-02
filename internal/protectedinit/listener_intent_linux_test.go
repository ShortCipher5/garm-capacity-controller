//go:build linux

package protectedinit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestListenerIntentRejectsUnknownRunnerRegistration(t *testing.T) {
	base := `"agentName":"runner-1","workFolder":"_work","ephemeral":true,"disableUpdate":true`
	for _, v := range []string{"", `,"agentId":null`, `,"agentId":0`, `,"agentId":-5`, `,"agentId":81.0`, `,"agentId":1e2`, `,"agentId":"81"`, `,"agentId":81,"AgentID":7`, `,"agentId":1,"agent\u0049d":2`} {
		if id, err := preparedRunnerID(jitFixture("{"+base+v+"}"), "runner-1"); err == nil || id != 0 {
			t.Fatalf("accepted unproven original numeric registration %s", v)
		}
	}
	for _, v := range []string{`,"agentId":81`, `,"AgentId":81`} {
		if id, err := preparedRunnerID(jitFixture("{"+base+v+"}"), "runner-1"); err != nil || id != 81 {
			t.Fatal("failed strict valid GARM id read", err)
		}
	}
}

func TestListenerIntentLeavesOrdinaryProtectedJITUnchanged(t *testing.T) {
	settings := `{"agentId":81,"agentName":"runner-1","gitHubUrl":"https://github.com/example/disposable","ephemeral":true,"workFolder":"_work","disableUpdate":true}`
	jit := jitFixture(settings)
	before := bytes.Clone(jit)
	id, err := preparedRunnerID(jit, "runner-1")
	if err != nil || id != 81 || !bytes.Equal(jit, before) {
		t.Fatal("ordinary GARM protected JIT refused or changed", err)
	}
	intent := validIntentForTest()
	intent.RunnerAgentID = id
	b, err := encodeListenerLaunchIntent(intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"runner-1", "https://github.com", "OAuth", "credentials", "fixture", "ephemeral", "disableUpdate", "job_id", "worker"} {
		if bytes.Contains(b, []byte(private)) {
			t.Fatalf("intent exposes unrelated bootstrap/job data: %s", private)
		}
	}
}

func validIntentForTest() ListenerLaunchIntent {
	return ListenerLaunchIntent{
		Version:        listenerLaunchIntentVersion,
		ResourceID:     "12345678-1234-1234-1234-123456789012",
		ManifestSHA256: strings.Repeat("a", 64),
		RunnerAgentID:  81,
		ObservedAt:     time.Now().UTC(),
	}
}

func TestListenerIntentStrictCanonicalRecord(t *testing.T) {
	r := validIntentForTest()
	raw, err := encodeListenerLaunchIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeListenerLaunchIntent(raw)
	if err != nil || got != r {
		t.Fatal("valid intent did not round trip", err)
	}
	for _, bad := range [][]byte{
		raw[:len(raw)-1],
		[]byte(strings.Replace(string(raw), "\"runner_agent_id\":81", "\"runner_agent_id\":81,\"runner_agent_id\":81", 1)),
		[]byte(strings.Replace(string(raw), "\"runner_agent_id\":81", "\"runner_agent_id\":81,\"job_exclusive\":true", 1)),
		[]byte(strings.Replace(string(raw), "runner_agent_id", "Runner_Agent_ID", 1)),
		[]byte(strings.Replace(string(raw), "12345678-1234-1234-1234-123456789012", "non-original", 1)),
		[]byte(strings.Replace(string(raw), "\"runner_agent_id\":81", "\"runner_agent_id\":0", 1)),
		bytes.Repeat([]byte("x"), 513),
	} {
		if result, err := DecodeListenerLaunchIntent(bad); err == nil || result != (ListenerLaunchIntent{}) {
			t.Fatal("noncanonical or forged intent accepted")
		}
	}
}

func TestListenerIntentOneWriterPrivateOnly(t *testing.T) {
	r := validIntentForTest()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := range 2 {
		copy := r
		copy.RunnerAgentID += int64(i)
		wg.Add(1)
		go func() { defer wg.Done(); results <- writeListenerLaunchIntent(d, copy) }()
	}
	wg.Wait()
	close(results)
	ok := 0
	for e := range results {
		if e == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("want exactly 1 accepted first attempt, got %d", ok)
	}
	p := filepath.Join(d, ListenerLaunchIntentFile)
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		t.Fatal("journal is not private", err)
	}
	raw, err := os.ReadFile(p)
	record, de := DecodeListenerLaunchIntent(raw)
	if err != nil || de != nil || record.RunnerAgentID != 81 && record.RunnerAgentID != 82 {
		t.Fatal("missing original one-shot record", err, de)
	}
	if err := writeListenerLaunchIntent(d, r); err == nil {
		t.Fatal("replayed listener launch accepted")
	}

	wide := filepath.Join(d, "wide")
	if err := os.Mkdir(wide, 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeListenerLaunchIntent(wide, r); err == nil {
		t.Fatal("public journal accepted")
	}
	link := filepath.Join(d, "journal-alias")
	if err := os.Symlink(wide, link); err != nil {
		t.Fatal(err)
	}
	if err := writeListenerLaunchIntent(link, r); err == nil {
		t.Fatal("symlink journal accepted")
	}
	internalLink := filepath.Join(wide, ListenerLaunchIntentFile)
	if err := os.Chmod(wide, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p, internalLink); err != nil {
		t.Fatal(err)
	}
	if err := writeListenerLaunchIntent(wide, r); err == nil {
		t.Fatal("symlink file accepted")
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatal("original launch was modified", err)
	}
}
