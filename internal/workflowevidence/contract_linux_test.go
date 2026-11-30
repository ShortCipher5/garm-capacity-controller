package workflowevidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

func setupFacts() (*Reader, cihealthsource.HistoryExpectation, time.Time, Metadata, Capture) {
	at := time.Now().UTC().Truncate(time.Second)
	start := at.Add(-time.Hour)
	end := start.Add(10 * time.Second)
	scope := cihealth.HistoryScope{Source: "fixture", RepositoryID: 5, WorkflowID: 6}
	job := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: 5, WorkflowID: 6, RunID: 7, Attempt: 1}, JobID: 8}
	repo := "66666666-6666-4666-8666-666666666666"
	row := cihealth.StockRowEvidence{SourceIdentity: strings.Repeat("2", 64), ControllerID: "22222222-2222-4222-8222-222222222222", RepositoryID: repo, PoolID: "77777777-7777-4777-8777-777777777777", RowID: "88888888-8888-4888-8888-888888888888", ProviderName: "incus", OwnershipFingerprint: strings.Repeat("9", 64), AgentID: 9, ObservedAt: end}
	epoch := cihealth.StockRunnerIncarnation{PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "reviewed", InstanceName: "runner", UUID: "33333333-3333-4333-8333-333333333333", Generation: "44444444-4444-4444-8444-444444444444", BootID: "55555555-5555-4555-8555-555555555555", ProcessStartTicks: 123, StartedAt: start.Add(-time.Minute)}
	exec := cihealth.StockJobExecutionObservation{Job: job, RunnerAgentID: 9, StartedAt: start, EndedAt: end, ObservedAt: end, State: cihealth.StockJobObservedEnded}
	enroll := cihealth.EnrolledRowScope{GitHubSource: scope.Source, GitHubRepositoryID: 5, SourceIdentity: row.SourceIdentity, ControllerID: row.ControllerID, RepositoryID: repo, PoolID: row.PoolID, ProviderName: row.ProviderName, OwnershipFingerprint: row.OwnershipFingerprint}
	key := cihealth.WorkflowResourceKey{Scope: cihealth.TrendScope(scope), DefinitionDigest: strings.Repeat("b", 64), JobDefinition: "build", Runner: cihealth.SizingCohortIdentity{Profile: "small", Revision: "v1"}}
	shape := cihealth.JobSizingShape{CPUMilli: 2000, RAMBytes: 4 << 30}
	m := Metadata{Key: key, Shape: shape, From: at.Add(-24 * time.Hour), Coverage: cihealth.TrendCoverageComplete, Rows: []JobMetadata{{Job: job, Key: key, Shape: shape, RiskKnown: true, Enrollment: enroll, Assignment: exec, Row: row}}}
	a := cihealth.StockJobResourceBinding{Job: job, RunnerIncarnation: strings.Repeat("1", 64), RunnerAgentID: 9, StockSourceID: row.SourceIdentity, StockInstanceUUID: row.RowID, StockPoolUUID: row.PoolID, Runtime: epoch, ObservedAt: start.Add(-time.Second), State: cihealth.StockRunnerObservedRunning}
	b := a
	b.ObservedAt = end
	v := CapturedJob{Job: job, AcceptedAt: end, Origin: cihealth.VerifiedProviderOrigin{Row: row, Incarnation: epoch, InstanceCreatedAt: epoch.StartedAt.Add(-time.Second), AllocationObservedAt: epoch.StartedAt}, Initial: a, Closing: b, Exclusive: exec, MaxGap: 30 * time.Second}
	for i, t := range []time.Time{start, end} {
		v.Points = append(v.Points, Point{epoch, cihealth.JobResourceSample{Job: job, RunnerIncarnation: a.RunnerIncarnation, At: t, CPUTimeNanos: cihealth.ResourceValue{Known: true, Value: uint64(i) * 5e9}, RAMBytes: cihealth.ResourceValue{Known: true, Value: 1 << 30}}})
	}
	return &Reader{scope: scope, garmRepo: repo}, cihealthsource.HistoryExpectation{Scope: scope, Cursor: cihealth.HistoryCursor{Revision: 1}}, at, m, Capture{[]CapturedJob{v}}
}
func TestReviewIndependentRetainedRecords(t *testing.T) {
	for _, mode := range []string{"good", "missing", "assignment", "scope", "observed-late", "missing-origin", "post-hoc-origin", "process-restart", "disk", "partial-label", "duplicate", "exclusive-window", "short-bound", "future", "stale-at-acceptance"} {
		t.Run(mode, func(t *testing.T) {
			r, target, at, m, c := setupFacts()
			p := &c.Jobs[0]
			switch mode {
			case "missing":
				c.Jobs = nil
			case "assignment":
				m.Rows[0].Assignment.RunnerAgentID++
			case "scope":
				r.garmRepo = "other"
			case "observed-late":
				p.Origin.Row.ObservedAt = at
			case "missing-origin":
				p.Origin = cihealth.VerifiedProviderOrigin{}
			case "post-hoc-origin":
				p.Origin.AllocationObservedAt = p.Closing.ObservedAt
			case "process-restart":
				p.Points[0].Runtime.ProcessStartTicks++
			case "disk":
				p.Points[0].Sample.DiskUsedBytes.Known = true
			case "partial-label":
				m.Coverage = cihealth.TrendCoveragePartial
			case "duplicate":
				c.Jobs = append(c.Jobs, *p)
			case "exclusive-window":
				p.Exclusive.EndedAt = p.Exclusive.EndedAt.Add(time.Second)
			case "short-bound":
				p.Closing.ObservedAt = p.Exclusive.EndedAt.Add(-time.Second)
			case "future":
				p.AcceptedAt = at.Add(time.Hour)
			case "stale-at-acceptance":
				p.AcceptedAt = at
			}
			sel, err := r.review(t.Context(), target, at, m, c)
			if mode != "good" && mode != "missing" && mode != "partial-label" {
				if err == nil {
					t.Fatal("invalid evidence accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			u := sel.Executions[m.Rows[0].Job].Usage
			if mode == "missing" {
				if u != nil {
					t.Fatal("invented observation")
				}
				return
			}
			if u == nil || u.Measured == nil || u.Measured.CPU.AverageMilliCPU != 500 || u.Measured.RAMMean.Bytes != 1<<30 || u.AsOf != p.AcceptedAt || sel.Coverage != m.Coverage {
				t.Fatalf("bad reviewed result: %+v", u)
			}
		})
	}
}
func TestPartitionSourceTrust(t *testing.T) {
	a, _, _ := ed25519.GenerateKey(rand.Reader)
	b, _, _ := ed25519.GenerateKey(rand.Reader)
	c := Config{5, 6, Pin{Socket: "/private/a", PublicKey: hex.EncodeToString(a), PeerUID: 59001}, Pin{Socket: "/private/b", PublicKey: hex.EncodeToString(b), PeerUID: 59002}}
	if !c.Valid() {
		t.Fatal("pins rejected")
	}
	for _, f := range []func(*Config){func(c *Config) { c.Capture.PublicKey = c.Metadata.PublicKey }, func(c *Config) { c.Capture.PeerUID = c.Metadata.PeerUID }, func(c *Config) { c.Capture.PeerUID = uint32(os.Geteuid()) }, func(c *Config) { c.Capture.PeerUID = 0 }, func(c *Config) { c.Metadata.Socket = c.Capture.Socket }} {
		x := c
		f(&x)
		if x.Valid() {
			t.Fatal("unseparated trust domains")
		}
	}
}
func TestFramingAndSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, mode := range []string{"good", "revoked", "other-role", "other-cursor", "replay", "wrong-key", "unknown-field"} {
		t.Run(mode, func(t *testing.T) {
			client, c := net.Pipe()
			defer client.Close()
			defer c.Close()
			if localPeer(client, uint32(os.Geteuid())) {
				t.Fatal("non-unix identity incorrectly accepted")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done := make(chan struct{})
			server := make(chan net.Conn, 1)
			go func() {
				defer close(done)
				defer c.Close()
				server <- c
				b, e := ReadFrame(c, 8192)
				if e != nil {
					return
				}
				var req Request
				if !canonical(b, &req) {
					return
				}
				body, _ := json.Marshal(Capture{})
				switch mode {
				case "other-role":
					req.Role = "metadata"
				case "other-cursor":
					req.Target.Cursor.Revision++
				case "replay":
					req.Nonce = "stale"
				case "unknown-field":
					body = []byte(`{"Jobs":null,"surprise":true}`)
				}
				sk := priv
				if mode == "wrong-key" {
					_, sk, _ = ed25519.GenerateKey(rand.Reader)
				}
				reply, _ := json.Marshal(Reply{body, ed25519.Sign(sk, SigningMessage(req, body))})
				WriteFrame(c, reply)
				<-ctx.Done()
			}()
			req := Request{Version: Version, Role: "capture", Nonce: "fixture", AsOf: time.Now().UTC()}
			p := Pin{PublicKey: hex.EncodeToString(pub), PeerUID: uint32(os.Geteuid())}

			var dst Capture
			conn, e := exchange(ctx, client, req, p, &dst)
			if mode == "good" || mode == "revoked" {
				if e != nil {
					t.Fatal(e)
				}
				lifetime, withdraw := context.WithCancel(t.Context())
				watch(conn, lifetime, withdraw)
				if mode == "revoked" {
					(<-server).Close()
					select {
					case <-lifetime.Done():
					case <-time.After(time.Second):
						t.Fatal("peer loss did not revoke")
					}
				}
				withdraw()
			} else if e == nil {
				conn.Close()
				t.Fatal("accepted invalid envelope or peer")
			}
			cancel()
			<-done
		})
	}
	if _, e := ReadFrame(bytes.NewReader([]byte{255, 255, 255, 255}), MaxFrame); e == nil {
		t.Fatal("unbounded read")
	}
}

func TestBoundedBodyBeforeTypedDecode(t *testing.T) {
	_, _, _, m, c := setupFacts()
	for _, v := range []any{m, c, Metadata{}, Capture{}} {
		b, _ := json.Marshal(v)
		if !boundedBody(b) {
			t.Fatal("rejected bounded v1 body", string(b))
		}
	}
	for _, b := range []string{`{"Jobs":[` + strings.Repeat("{},", maxJobs) + `{}]}`, `{"Jobs":[{"Points":[` + strings.Repeat("{},", maxPoints) + `{}]}]}`, `{"unknown":[{}]}`, `{"nested":` + strings.Repeat(`{"bad":`, 20) + `true` + strings.Repeat("}", 21), `{}{}`} {
		if boundedBody([]byte(b)) {
			t.Fatal("oversized or ambiguous signed payload accepted")
		}
	}
}

func TestReviewRejectsConflictingExclusiveClaimsAcrossCohorts(t *testing.T) {
	for _, test := range []string{"other signed assignment", "same immutable instance", "same GARM row", "different runners", "sequential"} {
		t.Run(test, func(t *testing.T) {
			r, target, at, m, c := setupFacts()
			other, capture := m.Rows[0], c.Jobs[0]
			other.Key.Runner.Matrix = "other-matrix"
			other.Job.JobID++
			capture.Job, capture.Initial.Job, capture.Closing.Job, capture.Exclusive.Job, other.Assignment.Job = other.Job, other.Job, other.Job, other.Job, other.Job
			capture.Points = slices.Clone(capture.Points)
			if test == "sequential" {
				d := capture.Exclusive.EndedAt.Sub(capture.Exclusive.StartedAt)
				for _, stamp := range []*time.Time{&capture.Initial.ObservedAt, &capture.Closing.ObservedAt, &capture.Exclusive.StartedAt, &capture.Exclusive.ObservedAt, &capture.Exclusive.EndedAt, &capture.AcceptedAt, &capture.Origin.Row.ObservedAt, &other.Row.ObservedAt} {
					*stamp = stamp.Add(d)
				}
				for i := range capture.Points {
					capture.Points[i].Sample.At = capture.Points[i].Sample.At.Add(d)
				}
			}
			if test == "same immutable instance" || test == "same GARM row" || test == "different runners" {
				// Claims individually pass the verifier even when independent
				// identity facts contradict the pair across cohort boundaries.
				capture.Initial.RunnerAgentID++
				capture.Closing.RunnerAgentID++
				capture.Exclusive.RunnerAgentID++
				other.Row.AgentID++
				if test == "same immutable instance" || test == "different runners" {
					other.Row.RowID = "99999999-9999-4999-8999-999999999999"
					capture.Initial.StockInstanceUUID, capture.Closing.StockInstanceUUID = other.Row.RowID, other.Row.RowID
				}
				if test == "same GARM row" || test == "different runners" {
					capture.Initial.Runtime.UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				}
			}
			capture.Initial.Runtime.InstanceName = "alternate-locator"
			capture.Initial.Runtime.ProcessStartTicks++
			capture.Closing.Runtime, capture.Origin.Incarnation = capture.Initial.Runtime, capture.Initial.Runtime
			capture.Origin.Row = other.Row
			other.Assignment = capture.Exclusive
			capture.Initial.RunnerIncarnation = strings.Repeat("a", 64)
			capture.Closing.RunnerIncarnation = capture.Initial.RunnerIncarnation
			for i := range capture.Points {
				capture.Points[i].Runtime = capture.Initial.Runtime
				capture.Points[i].Sample.Job = other.Job
				capture.Points[i].Sample.RunnerIncarnation = capture.Initial.RunnerIncarnation
			}
			// Each capture is valid in isolation, so a positive first record
			// or fallback name cannot be blamed for each failing pair.
			solo := m
			solo.Rows = []JobMetadata{other}
			if _, err := r.review(t.Context(), target, at, solo, Capture{Jobs: []CapturedJob{capture}}); err != nil {
				t.Fatal("invalid independent fixture", err)
			}
			m.Rows = append(m.Rows, other)
			if test != "other signed assignment" {
				c.Jobs = append(c.Jobs, capture)
			}
			_, err := r.review(t.Context(), target, at, m, c)
			shouldPass := test == "different runners" || test == "sequential"
			if shouldPass != (err == nil) {
				t.Fatal(test, err)
			}
		})
	}
}
