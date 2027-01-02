//go:build linux

package managedgarm

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestExplicitGatewaySuccessorRestartGeneration(t *testing.T) {
	p, orig, _ := successorFixture(t)
	h := func(c string) string { return strings.Repeat(c, 64) }
	r := gatewaySuccessorReceipt{
		Plan: p, Observation: gatewaySuccessorObservation{Original: orig},
		Generation: initialControllerURLGeneration{
			StockID: p.Candidate.GarmID, ControllerUUID: orig.Generation.ControllerUUID,
			BootID: "55555555-5555-4555-8555-555555555555", NetworkID: h("a"),
			Namespace: "net:[11]", NamespaceInode: 11, NamespaceDev: 1,
			PassthroughGeneration: h("b"), PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{11, 12, 13},
		},
	}
	live := r.Generation
	live.Namespace, live.NamespaceInode = "net:[12]", 12
	live.PassthroughGeneration = h("c")
	live.PIDs, live.Starts = [3]int{20, 21, 22}, [3]uint64{21, 22, 23}
	plan := p.Original
	plan.GatewaySuccessorSHA256 = r.digest()
	obs := orig
	obs.GatewaySuccessorSHA256 = r.digest()
	obs.Generation = live
	if successorObservationMatches(plan, r, obs) {
		t.Fatal("unreviewed new generation accepted")
	}
	obs.Generation = r.Generation
	if !successorObservationMatches(plan, r, obs) {
		t.Fatal("ordinary exact epoch no longer accepted")
	}
	plan.GatewaySuccessorRestartFromSHA256 = r.Generation.PassthroughGeneration
	obs.GatewaySuccessorRestartFromSHA256 = plan.GatewaySuccessorRestartFromSHA256
	if successorObservationMatches(plan, r, obs) {
		t.Fatal("unchanged epoch accepted as restart")
	}
	obs.Generation = live
	if !successorObservationMatches(plan, r, obs) {
		t.Fatal("explicit fresh restart rejected")
	}
	for _, mutate := range []func(*enrolledObservation){
		func(o *enrolledObservation) { o.Generation.StockID = h("f") },
		func(o *enrolledObservation) { o.Generation.ControllerUUID = live.BootID },
		func(o *enrolledObservation) { o.Generation.NetworkID = h("f") },
		func(o *enrolledObservation) { o.Generation.BootID = orig.Generation.ControllerUUID },
		func(o *enrolledObservation) { o.Generation.Namespace = r.Generation.Namespace },
		func(o *enrolledObservation) { o.Generation.NamespaceInode = r.Generation.NamespaceInode },
		func(o *enrolledObservation) { o.Generation.Starts[0] = r.Generation.Starts[0] },
		func(o *enrolledObservation) { o.Generation.Starts[1] = r.Generation.Starts[1] },
		func(o *enrolledObservation) { o.Generation.Starts[2] = r.Generation.Starts[2] },
		func(o *enrolledObservation) { o.Generation.PIDs[1] = o.Generation.PIDs[0] },
		func(o *enrolledObservation) { o.Generation.PassthroughGeneration = r.Generation.PassthroughGeneration },
		func(o *enrolledObservation) { o.Generation.PIDs[1] = 0 },
		func(o *enrolledObservation) { o.GatewaySuccessorSHA256 = h("f") },
		func(o *enrolledObservation) { o.GatewaySuccessorRestartFromSHA256 = h("f") },
		func(o *enrolledObservation) { o.JournalIdentity = h("f") },
		func(o *enrolledObservation) { o.Initial = h("f") },
		func(o *enrolledObservation) { o.Pair.IDs[0] = live.ControllerUUID },
		func(o *enrolledObservation) { o.PausedWriterBinding = "{}" },
		func(o *enrolledObservation) { o.PausedWriterSHA256 = h("f") },
	} {
		v := obs
		mutate(&v)
		if successorObservationMatches(plan, r, v) {
			t.Fatal("changed generation or custody accepted")
		}
	}
	// The pure historical comparator permits recycled nsfs only with
	// the explicit matching post-terminal pin. Actual live callers
	// separately require historicalPeerGenerationsAbsent.
	recycled := obs
	recycled.Generation.Namespace = r.Generation.Namespace
	recycled.Generation.NamespaceDev = r.Generation.NamespaceDev
	recycled.Generation.NamespaceInode = r.Generation.NamespaceInode
	if successorObservationMatches(plan, r, recycled) {
		t.Fatal("ordinary successor accepted recycled namespace")
	}
	postPlan := plan
	postPlan.PostTerminalRenewalSHA256 = h("e")
	recycled.PostTerminalRenewalSHA256 = h("e")
	if !successorObservationMatches(postPlan, r, recycled) {
		t.Fatal("exact post-terminal pin refused structural reuse")
	}
	recycled.PostTerminalRenewalSHA256 = h("f")
	if successorObservationMatches(postPlan, r, recycled) {
		t.Fatal("mismatched post-terminal pin accepted")
	}
	plan.PausedWriter = nil
	if successorObservationMatches(plan, r, obs) {
		t.Fatal("restart without original active writer")
	}
	_, f := enrollmentFixture(t)
	plan = p.Original
	plan.GatewaySuccessorRestartFromSHA256 = h("f")
	if _, e := plan.currentBoundary(f); e == nil {
		t.Fatal("restart without terminal successor pin")
	}
}

func TestRestartLifecyclePreservesOriginalExitAndRequiresFreshPeers(t *testing.T) {
	p, _, _ := successorFixture(t)
	now := time.Now().UTC()
	first := now.Add(-time.Minute)
	oldStop := now.Add(-4 * time.Minute)
	r := gatewaySuccessorReceipt{Plan: p, CompletedAt: now.Add(-3 * time.Minute), RecoverySHA256: strings.Repeat("a", 64)}
	review := gatewaySuccessorReview{IssuedAt: oldStop.Add(-time.Second), ExpiresAt: oldStop.Add(time.Second)}
	zero, noError := 0, ""
	var old restartLifecycleState
	old.ID, old.Image = p.Original.Original.Enrollment.Boundary.ControllerID, p.Original.Original.Enrollment.Boundary.ControllerImage
	old.RestartCount, old.State.Error = &zero, &noError
	old.State.Status, old.State.StartedAt, old.State.FinishedAt = "exited", oldStop.Add(-time.Hour).Format(time.RFC3339Nano), oldStop.Format(time.RFC3339Nano)
	var peers [3]restartLifecycleState
	gen := initialControllerURLGeneration{PIDs: [3]int{30, 31, 32}}
	for i := range peers {
		v := &peers[i]
		v.ID = [3]string{p.Candidate.GarmID, p.Candidate.ControllerID, p.Candidate.IngressID}[i]
		v.Image = [3]string{p.Candidate.GarmImage, p.Candidate.ControllerImage, p.Candidate.IngressImage}[i]
		v.RestartCount, v.State.Error = &zero, &noError
		v.State.Status, v.State.Running, v.State.Pid, v.State.StartedAt = "running", true, gen.PIDs[i], first.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano)
	}
	if a, b, e := restartLifecycleTimes(r, review, oldStop, old, peers, gen, now); e != nil || a != first.Format(time.RFC3339Nano) || b != first.Add(2*time.Second).Format(time.RFC3339Nano) {
		t.Fatal("fresh exact lifecycle rejected", e)
	}
	for _, mutate := range []func(*restartLifecycleState, *[3]restartLifecycleState){
		func(o *restartLifecycleState, _ *[3]restartLifecycleState) { o.State.Running = true },
		func(o *restartLifecycleState, _ *[3]restartLifecycleState) {
			o.State.FinishedAt = oldStop.Add(time.Nanosecond).Format(time.RFC3339Nano)
		},
		func(o *restartLifecycleState, _ *[3]restartLifecycleState) {
			o.State.StartedAt = review.IssuedAt.Format(time.RFC3339Nano)
		},
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) { p[1].ID = p[0].ID },
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) { p[1].Image = p[0].Image },
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) {
			p[0].State.StartedAt = r.CompletedAt.Format(time.RFC3339Nano)
		},
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) { p[2].State.Pid++ },
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) { p[2].State.Paused = true },
		func(_ *restartLifecycleState, p *[3]restartLifecycleState) { p[1].State.Error = nil },
	} {
		o, v := old, peers
		mutate(&o, &v)
		if _, _, e := restartLifecycleTimes(r, review, oldStop, o, v, gen, now); e == nil {
			t.Fatal("unknown or changed effect accepted")
		}
	}
}

func TestRestartFullDefinitionOnlyExactZeroDNSProjection(t *testing.T) {
	stockID, candidateID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	makeDef := func(host, img string) successorFullDefinition {
		return successorFullDefinition{Config: map[string]json.RawMessage{
			"Image": exclusionJSON(img), "Hostname": exclusionJSON(host), "Domainname": json.RawMessage(`""`),
			"User": json.RawMessage(`"65532:65532"`),
		}, HostConfig: map[string]json.RawMessage{
			"NetworkMode":   exclusionJSON("container:" + stockID),
			"RestartPolicy": json.RawMessage(`{"Name":"no","MaximumRetryCount":0}`), "AutoRemove": json.RawMessage(`false`),
			"Memory": json.RawMessage(`0`), "OomKillDisable": json.RawMessage(`false`),
			"Dns": json.RawMessage(`null`), "DnsSearch": json.RawMessage(`[]`), "DnsOptions": json.RawMessage(`null`),
		}}
	}
	candidate := container{ID: candidateID}
	candidate.State.Status, candidate.State.StartedAt = "created", "0001-01-01T00:00:00Z"
	old, next, stock := makeDef("stock", "old"), makeDef(candidateID[:12], "new"), makeDef("stock", "stock")
	want, e := checkedSharedGatewayDefinitions(old, next, stock, stockID, candidate)
	if e != nil {
		t.Fatal(e)
	}
	candidate.State.Status, candidate.State.StartedAt, candidate.State.Running, candidate.State.Pid = "running", time.Now().UTC().Format(time.RFC3339Nano), true, 22
	fresh := func() (successorFullDefinition, successorFullDefinition) {
		a, b := makeDef("stock", "old"), makeDef("stock", "new")
		a.HostConfig["Dns"], b.HostConfig["Dns"] = json.RawMessage("[]"), json.RawMessage("[]")
		a.HostConfig["DnsSearch"], b.HostConfig["DnsSearch"] = json.RawMessage("null"), json.RawMessage("[]")
		a.HostConfig["OomKillDisable"], b.HostConfig["OomKillDisable"] = json.RawMessage("null"), json.RawMessage("null")
		return a, b
	}
	a, b := fresh()
	if _, e = checkedSharedGatewayDefinitions(a, b, stock, stockID, candidate, want); e == nil {
		t.Fatal("ordinary effect path normalized restart DNS")
	}
	if got, e := checkedRestartSharedGatewayDefinitions(a, b, stock, stockID, candidate, want); e != nil || got != want {
		t.Fatal("exact committed zero-length DNS projection rejected", e)
	}
	for _, mutate := range []func(*successorFullDefinition, *successorFullDefinition){
		func(a, b *successorFullDefinition) {
			a.HostConfig["Dns"], b.HostConfig["Dns"] = json.RawMessage(`["1.2.3.4"]`), json.RawMessage(`["1.2.3.4"]`)
		},
		func(a, b *successorFullDefinition) { delete(a.HostConfig, "Dns"); delete(b.HostConfig, "Dns") },
		func(a, b *successorFullDefinition) {
			a.HostConfig["Memory"], b.HostConfig["Memory"] = json.RawMessage(`1`), json.RawMessage(`1`)
		},
		func(a, b *successorFullDefinition) {
			a.HostConfig["OomKillDisable"], b.HostConfig["OomKillDisable"] = json.RawMessage(`true`), json.RawMessage(`true`)
		},
		func(a, b *successorFullDefinition) {
			a.Config["User"], b.Config["User"] = json.RawMessage(`"0"`), json.RawMessage(`"0"`)
		},
	} {
		a, b := fresh()
		mutate(&a, &b)
		if _, e := checkedRestartSharedGatewayDefinitions(a, b, stock, stockID, candidate, want); e == nil {
			t.Fatal("unexpected definition mutation accepted")
		}
	}
}

func TestPostTerminalSuccessorRecycledNamespaceRequiresHistoricalAbsence(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	old := initialControllerURLGeneration{StockID: h("a"), ControllerUUID: "11111111-1111-4111-8111-111111111111", NetworkID: h("b"), BootID: "22222222-2222-4222-8222-222222222222", Namespace: "net:[42]", NamespaceDev: 4, NamespaceInode: 42, PassthroughGeneration: h("c"), PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{100, 101, 102}}
	next := old
	next.PassthroughGeneration = h("d")
	next.PIDs = [3]int{20, 21, 22}
	next.Starts = [3]uint64{200, 201, 202}
	absent := func(int) (uint64, error) { return 0, os.ErrNotExist }
	if freshGatewaySuccessorRestart(old, next) || !freshPostTerminalRestart(old, next, absent) {
		t.Fatal("generic loosened or post-terminal reuse refused")
	}
	initial := initialStockZeroObservation{StockID: old.StockID, ControllerUUID: old.ControllerUUID, BootID: old.BootID, PassthroughGeneration: old.PassthroughGeneration, Namespace: old.Namespace, NamespaceDev: old.NamespaceDev, NamespaceInode: old.NamespaceInode, ContainerPIDs: old.PIDs, ContainerStarts: old.Starts}
	if freshSuccessor(initial, next) || !freshPostTerminalInitialSuccessor(initial, next, absent) {
		t.Fatal("initial generic loosened or post-terminal reuse refused")
	}
	for i := range old.PIDs {
		for _, err := range []error{nil, os.ErrPermission} {
			read := func(pid int) (uint64, error) {
				if pid == old.PIDs[i] {
					return old.Starts[i], err
				}
				return absent(pid)
			}
			if freshPostTerminalRestart(old, next, read) || freshPostTerminalInitialSuccessor(initial, next, read) {
				t.Fatal("historical process not absent")
			}
		}
	}
	for _, mutate := range []func(*initialControllerURLGeneration){
		func(g *initialControllerURLGeneration) { g.BootID = "33333333-3333-4333-8333-333333333333" },
		func(g *initialControllerURLGeneration) { g.Starts[1] = old.Starts[1] },
		func(g *initialControllerURLGeneration) { g.Starts[0] = old.Starts[0] + 1 }, // newer own role, not newer than all historical peers
		func(g *initialControllerURLGeneration) { g.PIDs[1] = g.PIDs[0] },
		func(g *initialControllerURLGeneration) { g.PassthroughGeneration = old.PassthroughGeneration },
		func(g *initialControllerURLGeneration) { g.NamespaceInode = 0 },
	} {
		v := next
		mutate(&v)
		if freshPostTerminalRestart(old, v, absent) || freshPostTerminalInitialSuccessor(initial, v, absent) {
			t.Fatal("wrong or stale post-terminal generation")
		}
	}
	// A later original PID may legitimately be reused by a completely new
	// process, but only a strictly greater observed start tick proves it.
	reused := func(pid int) (uint64, error) { return uint64(pid + 300), nil }
	if !freshPostTerminalRestart(old, next, reused) || !freshPostTerminalInitialSuccessor(initial, next, reused) {
		t.Fatal("legitimate PID reuse denied")
	}
}
