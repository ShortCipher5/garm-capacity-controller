//go:build linux

package managedgarm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func successorFixture(t *testing.T) (GatewaySuccessorPlan, enrolledObservation, admission.PilotWriterObservation) {
	t.Helper()
	spec, _ := topologyFixture()
	spec.GuardedDirStagedGateway = true
	spec.RequireUnpublishedIngress = true
	h := func(c string) string { return strings.Repeat(c, 64) }
	pair := poolPair{IDs: [2]string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"}, Binding: poolBinding{Repositories: [2]string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}}}
	bind := &PausedPilotWriterBinding{AuthorityID: h("a"), GatewayClientLeafSHA256: h("e"), AllocatorClientLeafSHA256: h("f"), WriterServerLeafSHA256: h("d"), QualificationID: h("b"), GroupID: "33333333-3333-4333-8333-333333333333", Generation: 1, PauseOperationSequence: 40, LedgerDevice: 1, LedgerInode: 2, IdentityDevice: 3, IdentityInode: 4, ActivationSHA256: h("1"), PauseOperationSHA256: h("2"), BirthReceiptSHA256: [2]string{h("3"), h("4")}, RepositoryNumericIDs: [2]int64{7, 8}, ProviderNames: [2]string{"provider-a", "provider-b"}, ProviderClientLeaves: [2]string{h("a"), h("b")}, Hosts: [2]string{"host-a", "host-b"}, Repositories: pair.Binding.Repositories}
	controller := "44444444-4444-4444-8444-444444444444"
	p := GatewaySuccessorPlan{Original: EnrolledControllerPlan{Original: PoolEnrollment{Enrollment: RepositoryEnrollment{Boundary: spec, ControllerID: controller}, Pools: []ReviewedPool{{ProviderName: "provider-a"}, {ProviderName: "provider-b"}}}, PausedWriter: bind, LineageID: h("c")}, Candidate: spec, ExecutableSHA256: h("d")}
	p.Candidate.ControllerID = h("8")
	p.Candidate.ControllerImage = "sha256:" + h("9")
	pin, e := bind.validate(pair, p.Original.LineageID)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(bind)
	o := enrolledObservation{Generation: initialControllerURLGeneration{ControllerUUID: controller}, Pair: pair, LineageID: p.Original.LineageID, PlanSHA256: h("7"), PausedWriterSHA256: pin, PausedWriterBinding: string(raw)}
	w := admission.PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: admission.Tier1ActiveStatusReport{State: "grants_paused", Activated: true, GrantsPaused: true, Generation: 1, AuditSequence: 40, AuthorityID: bind.AuthorityID, QualificationID: bind.QualificationID, LineageID: o.LineageID, ControllerID: controller, GroupCharged: map[string]int64{bind.GroupID: 0}}}
	proof := &admission.ProspectivePilotProof{ObservedAt: w.ObservedAt.Add(time.Microsecond), LedgerDevice: bind.LedgerDevice, LedgerInode: bind.LedgerInode, IdentityDevice: bind.IdentityDevice, IdentityInode: bind.IdentityInode, ActivationSHA256: bind.ActivationSHA256, PauseOperationSHA256: bind.PauseOperationSHA256, PauseOperationSequence: bind.PauseOperationSequence, AuditSequence: 40, AuthorityID: bind.AuthorityID, LineageID: o.LineageID, ControllerID: controller, QualificationID: bind.QualificationID, Generation: bind.Generation, GatewayClientLeafSHA256: bind.GatewayClientLeafSHA256, AllocatorClientLeafSHA256: bind.AllocatorClientLeafSHA256, AuditSuffix: []admission.ProspectivePilotAudit{}}
	for i, id := range pair.IDs {
		proof.BirthScopes = append(proof.BirthScopes, admission.ProspectivePilotScope{PoolID: id, RepositoryID: bind.Repositories[i], Host: bind.Hosts[i], GroupID: bind.GroupID, ProviderName: bind.ProviderNames[i], ProviderClientLeaf: bind.ProviderClientLeaves[i], BirthReceiptSHA256: bind.BirthReceiptSHA256[i], RepositoryNumericID: bind.RepositoryNumericIDs[i]})
	}
	proof.ObservedAt = w.ObservedAt
	w.Prospective = proof

	return p, o, w
}
func TestGatewaySuccessorOnlyChangesGatewayAndRetainsPeers(t *testing.T) {
	p, _, _ := successorFixture(t)
	if !p.valid() {
		t.Fatal("exact candidate rejected")
	}
	for _, mutate := range []func(*GatewaySuccessorPlan){func(p *GatewaySuccessorPlan) { p.Candidate.GarmID = strings.Repeat("5", 64) }, func(p *GatewaySuccessorPlan) { p.Candidate.IngressImage = "sha256:" + strings.Repeat("5", 64) }, func(p *GatewaySuccessorPlan) { p.Candidate.AdminSecretDirectory = "/other" }, func(p *GatewaySuccessorPlan) { p.Candidate.RequireUnpublishedIngress = false }, func(p *GatewaySuccessorPlan) { p.Original.Enable = true }, func(p *GatewaySuccessorPlan) { p.Original.PausedWriter = nil }} {
		q := p
		mutate(&q)
		if q.valid() {
			t.Fatal("unreviewed delta accepted")
		}
	}
	a := initialControllerURLGeneration{StockID: p.Candidate.GarmID, ControllerUUID: "44444444-4444-4444-8444-444444444444", BootID: "55555555-5555-4555-8555-555555555555", Namespace: "net:[1]", NamespaceInode: 1, NamespaceDev: 1, NetworkID: strings.Repeat("a", 64), PassthroughGeneration: strings.Repeat("b", 64), PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{10, 11, 12}}
	b := a
	b.PassthroughGeneration = strings.Repeat("c", 64)
	b.PIDs[1] = 13
	b.Starts[1] = 13
	if !sameRetainedStockAndIngress(a, b) {
		t.Fatal("exact successor refused")
	}
	for _, mutate := range []func(*initialControllerURLGeneration){func(g *initialControllerURLGeneration) { g.PIDs[0]++ }, func(g *initialControllerURLGeneration) { g.Starts[2]++ }, func(g *initialControllerURLGeneration) { g.NamespaceInode++ }, func(g *initialControllerURLGeneration) { g.ControllerUUID = "drift" }, func(g *initialControllerURLGeneration) { g.Starts[1] = a.Starts[1] }, func(g *initialControllerURLGeneration) { g.PassthroughGeneration = a.PassthroughGeneration }} {
		q := b
		mutate(&q)
		if sameRetainedStockAndIngress(a, q) {
			t.Fatal("peer or generation drift accepted")
		}
	}
}
func TestGatewaySuccessorPausedWriterAndIndependentSignature(t *testing.T) {
	p, o, w := successorFixture(t)
	encode := func(v any) []byte { b, _ := json.Marshal(v); return b }
	if _, e := checkPilotWriter(encode(w), o, time.Now().UTC()); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*admission.PilotWriterObservation){func(w *admission.PilotWriterObservation) { w.Status.GrantsPaused = false }, func(w *admission.PilotWriterObservation) { w.Status.Generation++ }, func(w *admission.PilotWriterObservation) { w.Status.AuditSequence++ }, func(w *admission.PilotWriterObservation) { w.Status.ActiveGrantCount = 1 }, func(w *admission.PilotWriterObservation) { w.Status.HeldChargeCount = 1 }, func(w *admission.PilotWriterObservation) { w.Prospective.BirthScopes[0].RepositoryID = "foreign" }, func(w *admission.PilotWriterObservation) {
		w.Prospective.AuditSequence = 41
		w.Prospective.AuditSuffix = []admission.ProspectivePilotAudit{{Sequence: 41, Kind: "tier1_grants_resumed"}}
	}, func(w *admission.PilotWriterObservation) { w.Status.GroupCharged[p.Original.PausedWriter.GroupID] = 1 }, func(w *admission.PilotWriterObservation) { w.DormantPools = o.Pair.IDs[:] }, func(w *admission.PilotWriterObservation) { w.ObservedAt = time.Now().Add(-time.Hour) }} {
		var q admission.PilotWriterObservation
		_ = json.Unmarshal(encode(w), &q)
		mutate(&q)
		if _, e := checkPilotWriter(encode(q), o, time.Now().UTC()); e == nil {
			t.Fatal("untrusted or nonquiescent writer accepted")
		}
	}
	var advanced admission.PilotWriterObservation
	_ = json.Unmarshal(encode(w), &advanced)
	advanced.Status.AuditSequence = 44
	advanced.Prospective.AuditSequence = 46
	advanced.Prospective.AuditSuffix = []admission.ProspectivePilotAudit{{Sequence: 41, Kind: "reconciliation_started"}, {Sequence: 42, Kind: admission.GuardedInventoryStockHeld}, {Sequence: 43, Kind: "reconciliation_started"}, {Sequence: 44, Kind: "guarded_inventory_host_empty", Host: "host-a"}, {Sequence: 45, Kind: "guarded_inventory_host_empty", Host: "host-b"}, {Sequence: 46, Kind: "reconciliation_completed"}}
	if _, e := checkPilotWriter(encode(advanced), o, time.Now().UTC()); e != nil {
		t.Fatal("benign reconciliation refused", e)
	}
	if !prospectiveAuditExtends(encode(w), encode(advanced)) || prospectiveAuditExtends(encode(advanced), encode(w)) {
		t.Fatal("audit rollback accepted")
	}
	var alternate admission.PilotWriterObservation
	_ = json.Unmarshal(encode(advanced), &alternate)
	alternate.Prospective.AuditSuffix[1].Kind = admission.GuardedInventoryPhysicalHeld
	if prospectiveAuditExtends(encode(advanced), encode(alternate)) {
		t.Fatal("rewritten same-length reconciliation history accepted")
	}

	h := strings.Repeat("d", 64)
	r := gatewaySuccessorObservation{Version: "managed-gateway-successor/v1", PlanSHA256: p.digest(), Original: o, Candidate: p.Candidate, CandidateDefinitionSHA256: h, OriginalDefinitionSHA256: h, FullDefinitionSHA256: h, ExecutableSHA256: h, HistoricalReceiptSHA256: h, HistoricalIntentSHA256: h, StockOnlyFirewallSHA256: h}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	custody := encode(gatewaySuccessorCustody{WriterSHA256: hashBytes(encode(w)), NoConcurrentWriterOperations: true, HeldUntil: w.ObservedAt.Add(15 * time.Minute)})
	raw, sig, e := SignGatewaySuccessorReview(key, encode(r), encode(w), custody)
	if e != nil || !ed25519.Verify(pub, raw, sig) {
		t.Fatal("signed report failed", e)
	}
	if _, _, e = SignGatewaySuccessorReview(key, encode(r), encode(w), []byte("{}")); e == nil {
		t.Fatal("missing independent custody accepted")
	}
	r.Original.PausedWriterBinding = "{}"
	if _, _, e = SignGatewaySuccessorReview(key, encode(r), encode(w), custody); e == nil {
		t.Fatal("unbound writer accepted")
	}
}
func TestSharedGatewaySuccessorDockerHostnameTransition(t *testing.T) {
	stockID, candidateID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	makeDefinition := func(hostname, image string) successorFullDefinition {
		host, _ := json.Marshal(hostname)
		img, _ := json.Marshal(image)
		mode, _ := json.Marshal("container:" + stockID)
		return successorFullDefinition{
			Config:     map[string]json.RawMessage{"Image": img, "Hostname": host, "Domainname": json.RawMessage(`"example.test"`), "Env": json.RawMessage(`["PATH=/bin"]`), "User": json.RawMessage(`"65532:65532"`)},
			HostConfig: map[string]json.RawMessage{"NetworkMode": mode, "RestartPolicy": json.RawMessage(`{"Name":"no","MaximumRetryCount":0}`), "AutoRemove": json.RawMessage(`false`), "Binds": json.RawMessage(`["/old:/config:ro"]`)},
		}
	}
	candidate := container{ID: candidateID}
	candidate.State.Status, candidate.State.StartedAt = "created", "0001-01-01T00:00:00Z"
	old, next, stock := makeDefinition("stock-host", "old"), makeDefinition(candidateID[:12], "new"), makeDefinition("stock-host", "stock")
	want, err := checkedSharedGatewayDefinitions(old, next, stock, stockID, candidate)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(successorFullDefinition{Config: map[string]json.RawMessage{"Hostname": next.Config["Hostname"], "Domainname": next.Config["Domainname"], "Env": next.Config["Env"], "User": next.Config["User"]}, HostConfig: next.HostConfig})
	if want != hashBytes(raw) {
		t.Fatal("signed hash is not the actual dormant definition")
	}
	running := candidate
	running.State.Status, running.State.StartedAt, running.State.Running, running.State.Pid = "running", "2026-12-30T01:00:00Z", true, 1234
	got, err := checkedSharedGatewayDefinitions(old, makeDefinition("stock-host", "new"), stock, stockID, running)
	if err != nil || got != want {
		t.Fatal("exact inherited hostname not stable", err)
	}
	for _, name := range []string{"arbitrary", "stock-host", "missing", "wrong-network", "wrong-stock", "domain", "env", "user", "mount", "privileged", "already-started", "wrong-phase", "paused", "running-own", "running-domain", "running-env"} {
		t.Run(name, func(t *testing.T) {
			a, b, c := makeDefinition("stock-host", "old"), makeDefinition(candidateID[:12], "new"), makeDefinition("stock-host", "stock")
			row := candidate
			switch name {
			case "arbitrary":
				b.Config["Hostname"] = json.RawMessage(`"other"`)
			case "stock-host":
				b.Config["Hostname"] = json.RawMessage(`"stock-host"`)
			case "missing":
				delete(b.Config, "Hostname")
			case "wrong-network":
				a.HostConfig["NetworkMode"], b.HostConfig["NetworkMode"] = json.RawMessage(`"container:wrong"`), json.RawMessage(`"container:wrong"`)
			case "wrong-stock":
				c.Config["Hostname"] = json.RawMessage(`"other"`)
			case "domain":
				b.Config["Domainname"] = json.RawMessage(`"other"`)
			case "env":
				b.Config["Env"] = json.RawMessage(`["LD_PRELOAD=x"]`)
			case "user":
				b.Config["User"] = json.RawMessage(`"0"`)
			case "mount":
				b.HostConfig["Binds"] = json.RawMessage(`["/:/host"]`)
			case "privileged":
				b.HostConfig["Privileged"] = json.RawMessage(`true`)
			case "already-started":
				row.State.StartedAt = "2026-12-30T01:00:00Z"
			case "wrong-phase":
				row.State.Status = "exited"
			case "paused":
				row.State.Paused = true
			case "running-own":
				row = running
			case "running-domain":
				row = running
				b = makeDefinition("stock-host", "new")
				b.Config["Domainname"] = json.RawMessage(`""`)
			case "running-env":
				row = running
				b = makeDefinition("stock-host", "new")
				b.Config["Env"] = json.RawMessage(`["LD_PRELOAD=x"]`)
			}
			if _, err := checkedSharedGatewayDefinitions(a, b, c, stockID, row); err == nil {
				t.Fatal("invalid candidate accepted")
			}
		})
	}
}

func TestSharedGatewaySuccessorDockerOOMDefault(t *testing.T) {
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	stockID, candidateID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	definition := func(host, image, oom, memory string) successorFullDefinition {
		d := successorFullDefinition{
			Config:     map[string]json.RawMessage{"Image": encode(image), "Hostname": encode(host), "Domainname": json.RawMessage(`""`)},
			HostConfig: map[string]json.RawMessage{"NetworkMode": encode("container:" + stockID), "RestartPolicy": json.RawMessage(`{"Name":"no","MaximumRetryCount":0}`), "AutoRemove": json.RawMessage(`false`)},
		}
		if oom != "" {
			d.HostConfig["OomKillDisable"] = json.RawMessage(oom)
		}
		if memory != "" {
			d.HostConfig["Memory"] = json.RawMessage(memory)
		}
		return d
	}
	for _, tc := range []struct {
		name, oldOOM, nextOOM, oldMemory, nextMemory string
		extraDiff, valid                             bool
	}{
		{"default", "null", "false", "0", "0", false, true},
		{"already-false", "false", "false", "0", "0", false, true},
		{"reverse", "false", "null", "0", "0", false, false},
		{"true", "null", "true", "0", "0", false, false},
		{"old-true", "true", "false", "0", "0", false, false},
		{"old-missing", "", "false", "0", "0", false, false},
		{"new-missing", "null", "", "0", "0", false, false},
		{"wrong-oom-type", "null", `"false"`, "0", "0", false, false},
		{"old-wrong-oom-type", `"null"`, "false", "0", "0", false, false},
		{"memory-nonzero", "null", "false", "1024", "1024", false, false},
		{"memory-mismatch", "null", "false", "0", "1024", false, false},
		{"memory-missing", "null", "false", "", "0", false, false},
		{"memory-missing-both", "null", "false", "", "", false, false},
		{"memory-null", "null", "false", "null", "null", false, false},
		{"memory-wrong-type", "null", "false", `"0"`, `"0"`, false, false},
		{"other-difference", "null", "false", "0", "0", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := definition("stock", "old", tc.oldOOM, tc.oldMemory)
			next := definition(candidateID[:12], "new", tc.nextOOM, tc.nextMemory)
			stock := definition("stock", "stock", "false", "0")
			if tc.extraDiff {
				next.HostConfig["Privileged"] = json.RawMessage(`true`)
			}
			row := container{ID: candidateID}
			row.State.Status, row.State.StartedAt = "created", "0001-01-01T00:00:00Z"
			got, err := checkedSharedGatewayDefinitions(old, next, stock, stockID, row)
			if (err == nil) != tc.valid {
				t.Fatal("unexpected result", err)
			}
			if !tc.valid {
				return
			}
			if string(old.HostConfig["OomKillDisable"]) != tc.oldOOM {
				t.Fatal("original definition mutated")
			}
			delete(next.Config, "Image")
			if got != hashBytes(encode(next)) {
				t.Fatal("candidate hash does not retain raw OOM setting")
			}
			running := definition("stock", "new", tc.nextOOM, tc.nextMemory)
			row.State.Status, row.State.StartedAt, row.State.Running, row.State.Pid = "running", "2026-12-30T01:00:00Z", true, 1234
			after, err := checkedSharedGatewayDefinitions(old, running, stock, stockID, row)
			if err != nil || after != got {
				t.Fatal("running candidate is not stable", err)
			}

			if tc.name == "default" {
				// Actual installed Docker 26.1.5: dormant false then running
				// null; both original and candidate have Memory:0.
				running = definition("stock", "new", "null", "0")
				after, err = checkedSharedGatewayDefinitions(old, running, stock, stockID, row, got)
				if err != nil || after != got {
					t.Fatal("exact signed dormant OOM projection refused", err)
				}
				for _, mutate := range []func(*successorFullDefinition){func(d *successorFullDefinition) { d.HostConfig["Memory"] = json.RawMessage("1") }, func(d *successorFullDefinition) { d.HostConfig["OomKillDisable"] = json.RawMessage("true") }, func(d *successorFullDefinition) { delete(d.HostConfig, "OomKillDisable") }, func(d *successorFullDefinition) { d.HostConfig["Privileged"] = json.RawMessage("true") }} {
					bad := definition("stock", "new", "null", "0")
					mutate(&bad)
					if h, e := checkedSharedGatewayDefinitions(old, bad, stock, stockID, row, got); e == nil && h == got {
						t.Fatal("invalid OOM projection matched prior commitment")
					}
				}
				if h, e := checkedSharedGatewayDefinitions(old, running, stock, stockID, row, strings.Repeat("f", 64)); e == nil && h == got {
					t.Fatal("uncommitted projection accepted")
				}
			}
		})
	}
}

func TestGatewayCandidateRawStateRequiresPristineCreate(t *testing.T) {
	c := container{}
	c.State.Status, c.State.StartedAt = "created", "0001-01-01T00:00:00Z"
	zero, one := 0, 1
	valid := json.RawMessage(`{"Error":"","ExitCode":0,"FinishedAt":"0001-01-01T00:00:00Z"}`)
	if checkGatewayCandidateRawState(valid, &zero, c) != nil {
		t.Fatal("pristine created rejected")
	}
	for _, state := range []string{`{}`, `{"Error":"","ExitCode":0}`, `{"Error":"","FinishedAt":"0001-01-01T00:00:00Z"}`, `{"ExitCode":0,"FinishedAt":"0001-01-01T00:00:00Z"}`, `{"Error":"failed start","ExitCode":0,"FinishedAt":"0001-01-01T00:00:00Z"}`, `{"Error":"","ExitCode":128,"FinishedAt":"0001-01-01T00:00:00Z"}`, `{"Error":"","ExitCode":0,"FinishedAt":"2026-12-30T01:00:00Z"}`} {
		if checkGatewayCandidateRawState(json.RawMessage(state), &zero, c) == nil {
			t.Fatal("invalid raw state accepted", state)
		}
	}
	for _, count := range []*int{nil, &one} {
		if checkGatewayCandidateRawState(valid, count, c) == nil {
			t.Fatal("missing or nonzero restart count accepted")
		}
	}
	c.State.Running, c.State.Status, c.State.StartedAt = true, "running", "2026-12-30T01:00:00.123456789Z"
	if checkGatewayCandidateRawState(valid, &zero, c) != nil {
		t.Fatal("valid running state rejected")
	}
	for _, at := range []string{"", "invalid", "0001-01-01T00:00:00Z"} {
		c.State.StartedAt = at
		if checkGatewayCandidateRawState(valid, &zero, c) == nil {
			t.Fatal("invalid running timestamp accepted", at)
		}
	}
}

func TestGatewaySuccessorDefinitionsAndOneShotEffects(t *testing.T) {
	for _, mode := range []string{"exact", "mount", "restart", "remove", "privileged", "env"} {
		mk := func(image string) successorFullDefinition {
			return successorFullDefinition{Config: map[string]json.RawMessage{"Image": json.RawMessage(`"` + image + `"`), "Env": json.RawMessage(`["PATH=/bin"]`)}, HostConfig: map[string]json.RawMessage{"RestartPolicy": json.RawMessage(`{"Name":"no","MaximumRetryCount":0}`), "AutoRemove": json.RawMessage(`false`), "Binds": json.RawMessage(`["/old:/config:ro"]`), "Privileged": json.RawMessage(`false`)}}
		}
		a, b := mk("old"), mk("new")
		switch mode {
		case "mount":
			b.HostConfig["Binds"] = json.RawMessage(`["/:/host"]`)
		case "restart":
			b.HostConfig["RestartPolicy"] = json.RawMessage(`{"Name":"always"}`)
		case "remove":
			b.HostConfig["AutoRemove"] = json.RawMessage(`true`)
		case "privileged":
			b.HostConfig["Privileged"] = json.RawMessage(`true`)
		case "env":
			b.Config["Env"] = json.RawMessage(`["LD_PRELOAD=x"]`)
		}
		if _, e := checkedSuccessorDefinitions(a, b); (e == nil) != (mode == "exact") {
			t.Fatal(mode, e)
		}
	}
	for _, failure := range []int{-1, 0, 1} {
		_, f := enrollmentFixture(t)
		steps := [2]restartStep{{strings.Repeat("a", 64), "stop"}, {strings.Repeat("b", 64), "start"}}
		n := 0
		effect := func(_ context.Context, s restartStep) error {
			if n >= 2 || steps[n] != s {
				t.Fatal("wrong effect", s)
			}
			n++
			if n-1 == failure {
				return ErrBoundary
			}
			return nil
		}
		ok := func(int) error { return nil }
		ctx := context.Background()
		e := performGatewaySteps(ctx, f, strings.Repeat("c", 64), steps, ok, effect, ok)
		if (e == nil) != (failure == -1) {
			t.Fatal(failure, e)
		}
		want := 2
		if failure == 0 {
			want = 1
		}
		if n != want {
			t.Fatal("unexpected number of effects", n)
		}
		if e := performGatewaySteps(ctx, f, strings.Repeat("c", 64), steps, ok, effect, ok); e == nil || n != want {
			t.Fatal("retry escaped terminal journal")
		}
		if _, e := f.root.Lstat(successorPrefix + "0-pending.json"); os.IsNotExist(e) {
			t.Fatal("missing durable pending")
		}
	}
}
func TestWriterOnlyGatewayRejectsDirectOwnerAndExtraRoutes(t *testing.T) {
	plan, o, _ := successorFixture(t)
	p := plan.Original
	p.Relay.Config.WriterEndpoint = "172.31.248.1:19440"
	tls := func(name string) map[string]string {
		return map[string]string{"ca": "/run/controlplane/config/ca.pem", "certificate": "/run/controlplane/config/" + name + ".pem", "key": "/run/controlplane/config/" + name + ".key"}
	}
	cfg := map[string]any{"listen": "127.0.0.1:9443", "controller": p.Original.Enrollment.ControllerID, "server_tls": tls("server"), "pools": map[string]any{o.Pair.IDs[0]: map[string]any{}, o.Pair.IDs[1]: map[string]any{}}, "stock_provider_scopes": []map[string]string{{"controller": p.Original.Enrollment.ControllerID, "pool_id": o.Pair.IDs[0], "provider_name": "provider-a", "client_fingerprint": strings.Repeat("a", 64)}, {"controller": p.Original.Enrollment.ControllerID, "pool_id": o.Pair.IDs[1], "provider_name": "provider-b", "client_fingerprint": strings.Repeat("b", 64)}}, "allocator_loop": map[string]any{"repository_ids": o.Pair.Binding.Repositories, "interval_seconds": 60, "grant_ttl_seconds": 60}, "garm": map[string]any{"managed_proxy": true, "proxy_server_key_pin": strings.Repeat("c", 64), "endpoint": "https://127.0.0.1:9445", "providers": []string{"provider-a", "provider-b"}, "tls": tls("demand")}, "active_tier1_writer": map[string]any{"endpoint": "https://" + p.Relay.Config.WriterEndpoint, "server_leaf_fingerprint": strings.Repeat("d", 64), "expected_lineage_id": p.LineageID, "expected_qualification_id": p.PausedWriter.QualificationID, "expected_generation": uint64(1), "gateway_tls": tls("writer-gateway"), "allocator_tls": tls("writer-allocator"), "guarded_dir_lane_pools": o.Pair.IDs}}
	raw, _ := json.Marshal(cfg)
	if writerOnlyGatewayConfig(raw, p, o.Pair) != nil {
		t.Fatal("static writer-only gateway refused")
	}
	for _, field := range []string{"native_stock", "database", "hosts", "job_observer", "admin", "demand_observer_config_file"} {
		var clone map[string]any
		_ = json.Unmarshal(raw, &clone)
		clone[field] = "unsafe"
		b, _ := json.Marshal(clone)
		if writerOnlyGatewayConfig(b, p, o.Pair) == nil {
			t.Fatal("local/owner path accepted", field)
		}
	}
}
