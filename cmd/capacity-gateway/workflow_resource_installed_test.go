package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	we "github.com/ShortCipher5/garm-capacity-controller/internal/workflowevidence"
)

func awaitSignedDashboard(t *testing.T, client *http.Client, address, token string) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequest("GET", "https://"+address+"/admin/api/v1/ci-health/sizing", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(err, resp.StatusCode)
		}
		if strings.Contains(string(b), `"job":"700"`) && strings.Contains(string(b), `"cpu_average":"500"`) && strings.Contains(string(b), `"ram_peak":"1073741824"`) {
			if strings.Contains(string(b), `"disk_peak":`) {
				t.Fatal("invented disk")
			}
			return
		}
		if time.Now().After(until) {
			t.Fatal("no exact measurement from installed startup and retained timing", string(b))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A disposable test-only peer runs under its own Linux UID and holds its lease
// open on the accepted socket. Private signing keys never enter installed code.
const testEvidencePeer = `
import socket, sys
def exact(f,n):
    out = f.read(n)
    if len(out) != n: raise EOFError
    return out
s=socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1]); s.listen(1)
sys.stdout.buffer.write(b"R"); sys.stdout.buffer.flush()
c,_=s.accept(); stream=c.makefile('rb')
header=exact(stream,4); n=int.from_bytes(header,'big')
if n < 1 or n > 8192: raise ValueError()
sys.stdout.buffer.write(header+exact(stream,n)); sys.stdout.buffer.flush()
f=sys.stdin.buffer
header=exact(f,4); n=int.from_bytes(header,'big')
if n < 1 or n > (4<<20): raise ValueError()
c.sendall(header+exact(f,n))
f.read(1)
`

func enrolledFixtureSources(t *testing.T, f *ciHistoryFixture) *we.Config {
	t.Helper()
	mk := func(uid uint32, role string) we.Pin {
		dir, err := os.MkdirTemp("/tmp", "gcc-metrics-peer-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		if err = os.Chown(dir, int(uid), int(uid)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "s")
		cmd := exec.Command("python3", "-I", "-c", testEvidencePeer, path)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		cmd.Stderr = os.Stderr
		r, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		w, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { w.Close(); cmd.Process.Kill(); cmd.Wait() })
		br := bufio.NewReader(r)
		b, err := br.ReadByte()
		if err != nil || b != 'R' {
			t.Fatal("fixture peer failed to listen", err)
		}
		pub, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			raw, e := we.ReadFrame(br, 8192)
			if e != nil {
				return
			}
			var req we.Request
			if json.Unmarshal(raw, &req) != nil || req.Version != we.Version || req.Role != role || req.Target.Cursor.Revision != 1 {
				return
			}
			m, c := installedFixtureFacts(f, req)
			var data any = m
			if role == "capture" {
				data = c
			}
			body, _ := json.Marshal(data)
			reply, _ := json.Marshal(we.Reply{Body: body, Signature: ed25519.Sign(sk, we.SigningMessage(req, body))})
			_ = we.WriteFrame(w, reply)
		}()
		return we.Pin{Socket: path, PeerUID: uid, PublicKey: hex.EncodeToString(pub)}
	}
	return &we.Config{RepositoryID: 621, WorkflowID: 622, Metadata: mk(59001, "metadata"), Capture: mk(59002, "capture")}
}

func installedFixtureFacts(f *ciHistoryFixture, req we.Request) (we.Metadata, we.Capture) {
	scope := req.Target.Scope
	start, end := f.fixtureJobStart, f.fixtureJobStart.Add(10*time.Second)
	job := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, RunID: 623, Attempt: 1}, JobID: 700}
	row := cihealth.StockRowEvidence{SourceIdentity: strings.Repeat("2", 64), ControllerID: "22222222-2222-4222-8222-222222222222", RepositoryID: "66666666-6666-4666-8666-666666666666", PoolID: "77777777-7777-4777-8777-777777777777", RowID: "88888888-8888-4888-8888-888888888888", ProviderName: "incus", OwnershipFingerprint: strings.Repeat("9", 64), AgentID: 9, ObservedAt: end}
	epoch := cihealth.StockRunnerIncarnation{PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "reviewed", InstanceName: "runner", UUID: "33333333-3333-4333-8333-333333333333", Generation: "44444444-4444-4444-8444-444444444444", BootID: "55555555-5555-4555-8555-555555555555", ProcessStartTicks: 123, StartedAt: start.Add(-time.Minute)}
	ex := cihealth.StockJobExecutionObservation{Job: job, RunnerAgentID: row.AgentID, StartedAt: start, EndedAt: end, ObservedAt: end, State: cihealth.StockJobObservedEnded}
	enroll := cihealth.EnrolledRowScope{GitHubSource: scope.Source, GitHubRepositoryID: scope.RepositoryID, SourceIdentity: row.SourceIdentity, ControllerID: row.ControllerID, RepositoryID: row.RepositoryID, PoolID: row.PoolID, ProviderName: row.ProviderName, OwnershipFingerprint: row.OwnershipFingerprint}
	key := cihealth.WorkflowResourceKey{Scope: cihealth.TrendScope(scope), DefinitionDigest: strings.Repeat("b", 64), JobDefinition: "build", Runner: cihealth.SizingCohortIdentity{Profile: "small", Revision: "v1"}}
	shape := cihealth.JobSizingShape{CPUMilli: 2000, RAMBytes: 4 << 30}
	m := we.Metadata{Key: key, Shape: shape, From: req.AsOf.Add(-24 * time.Hour), Coverage: cihealth.TrendCoverageComplete, Rows: []we.JobMetadata{{Job: job, Key: key, Shape: shape, RiskKnown: true, Enrollment: enroll, Assignment: ex, Row: row}}}
	a := cihealth.StockJobResourceBinding{Job: job, RunnerIncarnation: strings.Repeat("1", 64), RunnerAgentID: row.AgentID, StockSourceID: row.SourceIdentity, StockInstanceUUID: row.RowID, StockPoolUUID: row.PoolID, Runtime: epoch, ObservedAt: start.Add(-time.Second), State: cihealth.StockRunnerObservedRunning}
	b := a
	b.ObservedAt = end
	v := we.CapturedJob{Job: job, AcceptedAt: end, Origin: cihealth.VerifiedProviderOrigin{Row: row, Incarnation: epoch, InstanceCreatedAt: epoch.StartedAt.Add(-time.Second), AllocationObservedAt: epoch.StartedAt}, Initial: a, Closing: b, Exclusive: ex, MaxGap: 30 * time.Second}
	for i, at := range []time.Time{start, end} {
		v.Points = append(v.Points, we.Point{Runtime: epoch, Sample: cihealth.JobResourceSample{Job: job, RunnerIncarnation: a.RunnerIncarnation, At: at, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: uint64(i) * 5e9}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 1 << 30}}})
	}
	return m, we.Capture{Jobs: []we.CapturedJob{v}}
}
