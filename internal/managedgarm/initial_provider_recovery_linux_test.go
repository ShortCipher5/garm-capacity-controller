package managedgarm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestInitialDefinitionUnorderedDockerMounts(t *testing.T) {
	_, rows := topologyFixture()
	for _, row := range rows {
		original := slices.Clone(row.Mounts)
		want := initialDefinitionHash(row)
		if want == "" || !slices.Equal(original, row.Mounts) {
			t.Fatal("invalid or modified baseline")
		}
		slices.Reverse(row.Mounts)
		row.State.Pid = 0
		row.State.Running = false
		if initialDefinitionHash(row) != want {
			t.Fatal("Docker mount enumeration order changed identity")
		}
		for _, edit := range []func(*container){
			func(c *container) { c.Mounts[0].RW = !c.Mounts[0].RW },
			func(c *container) { c.Mounts[0].Source += "-drift" },
			func(c *container) { c.Mounts[0].Destination += "-drift" },
			func(c *container) { c.Mounts = append(c.Mounts, c.Mounts[0]) },
			func(c *container) { c.Mounts = nil },
			func(c *container) { c.Config.Env = nil },
			func(c *container) { c.Args = nil },
			func(c *container) { c.HostConfig.NetworkMode = "host" },
			func(c *container) { c.Image = "other" },
		} {
			changed := row
			changed.Mounts = slices.Clone(row.Mounts)
			edit(&changed)
			if initialDefinitionHash(changed) == want {
				t.Fatal("definition drift accepted")
			}
		}
	}
}

// Stop before the next pending marker. The on-disk journal must be the only
// source of the next index and the identities of any fresh processes.
func interruptedProvider(t *testing.T, n int) (initialProviderJournal, *bootstrapFiles) {
	t.Helper()
	r, f := initialProviderFixture(t)
	r.Version = providerTransitionV2
	r.Stock.ContainerPIDs = [3]int{123, 124, 125}
	r.Stock.ContainerStarts = [3]uint64{2, 3, 4}
	r.Stage = &initialProviderStageBinding{Names: []string{"a", "b"}}
	d := strings.Repeat("b", 64)
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	r.Evidence = &initialProviderEvidence{Started: [3]string{stamp, stamp, stamp}, Definitions: [3]string{d, d, d}, ReviewerSPKISHA256: d, ReviewSHA256: d, StockProofSHA256: d}
	if persistInitialProviderBoundFiles(f, r) != nil {
		t.Fatal("fixture intent")
	}
	tracker := initialRuntimeTracking{Original: r.Stock}
	calls := 0
	err := runInitialProviderSuffix(t.Context(), f, r, 0, &tracker, func(_ context.Context, op initialProviderOperation) error {
		if calls == n {
			return providerFailure(n, "inspect", "gateway-definition")
		}
		return nil
	}, func(_ context.Context, op initialProviderOperation) error {
		if op != r.Operations[calls] {
			t.Fatal("order")
		}
		calls++
		if calls > 4 {
			return tracker.check(calls-5, calls, 200+calls, 50)
		}
		return nil
	})
	if calls != n || (n < 7 && (!errors.Is(err, ErrBoundary) || InitialProviderDiagnostic(err) != fmt.Sprintf("initial-provider step=%d phase=precheck predicate=gateway-definition", n))) || (n == 7 && err != nil) {
		t.Fatal(calls, err)
	}
	return r, f
}

func TestProviderConfirmedPrefixContinuesOnlyUntouchedSuffix(t *testing.T) {
	for n := 1; n <= 7; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			r, f := interruptedProvider(t, n)
			prefix, err := readProviderPrefix(f, r.Spec)
			if err != nil || prefix.Cursor != n || prefix.Returned != (n == 7) {
				t.Fatal(prefix.Cursor, err)
			}
			count := n
			if !prefix.Returned {
				err = runInitialProviderSuffix(t.Context(), f, prefix.Journal, n, &prefix.Tracking, func(context.Context, initialProviderOperation) error { return nil }, func(_ context.Context, op initialProviderOperation) error {
					if op != r.Operations[count] {
						t.Fatal("replay or skip")
					}
					count++
					if count > 4 {
						return prefix.Tracking.check(count-5, count, 200+count, 50)
					}
					return nil
				})
			}
			if err != nil || count != 7 {
				t.Fatal(count, err)
			}
			end, err := readProviderPrefix(f, r.Spec)
			if err != nil || !end.Returned || end.Tracking.FreshPIDs != [3]int{205, 206, 207} || end.Tracking.check(0, 7, 305, 50) == nil {
				t.Fatal("lost successor binding", err)
			}
			after := r.Stock
			after.ContainerPIDs, after.ContainerStarts = end.Tracking.FreshPIDs, end.Tracking.FreshStarts
			if err = f.create(transitionStem+"complete.json", initialProviderTransitionReceipt{Stock: after, Stage: *r.Stage}); err != nil {
				t.Fatal(err)
			}
			if _, err = readInitialProviderTransitionEvidence(f, r.Spec); err != nil {
				t.Fatal("completion rejected", err)
			}
			if _, err = readProviderPrefix(f, r.Spec); err == nil {
				t.Fatal("reopened completion")
			}
		})
	}
}

func TestRecoveryRejectsUnprovedHistory(t *testing.T) {
	r, f := initialProviderFixture(t)
	if persistInitialProviderBoundFiles(f, r) != nil {
		t.Fatal("v1 fixture")
	}
	if _, err := readProviderPrefix(f, r.Spec); !strings.Contains(InitialProviderDiagnostic(err), "new-generation-required") {
		t.Fatal("legacy evidence", err)
	}
	for _, name := range []string{providerEventPath(1, "pending"), providerEventPath(1, "confirmed"), providerEventPath(3, "pending"), providerEventPath(7, "confirmed"), transitionStem + "effects-returned.json", transitionStem + "complete.json"} {
		r, f := interruptedProvider(t, 1)
		if f.create(name, "untrusted") != nil {
			t.Fatal(name)
		}
		if _, err := readProviderPrefix(f, r.Spec); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for n := 0; n < 7; n++ {
		r, f := interruptedProvider(t, n)
		if err := f.create(providerEventPath(n, "pending"), initialProviderJournalEvent{Index: n, Operation: r.Operations[n]}); err != nil {
			t.Fatal(err)
		}
		if _, err := readProviderPrefix(f, r.Spec); err == nil {
			t.Fatal("accepted ambiguous effect", n)
		}
	}
	r, f = interruptedProvider(t, 2)
	if err := f.root.Remove(providerEventPath(0, "confirmed")); err != nil {
		t.Fatal(err)
	}
	if _, err := readProviderPrefix(f, r.Spec); err == nil {
		t.Fatal("accepted gap")
	}
}

func TestProviderRecoveryReview(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	r, f := interruptedProvider(t, 1)
	prefix, err := readProviderPrefix(f, r.Spec)
	if err != nil {
		t.Fatal(err)
	}
	prefix.Journal.Evidence.ReviewerSPKISHA256 = hashBytes(der)
	now := time.Now().UTC()
	review := providerRecoveryReview{"managed-provider-recovery/v1", prefix.Digest, 1, now, now.Add(15 * time.Minute)}
	raw, _ := json.Marshal(review)
	sig := ed25519.Sign(key, raw)
	verify := func(at time.Time) error {
		_, err := verifyProviderRecoveryReview(prefix, raw, sig, pemKey, at)
		return err
	}
	if verify(now) != nil || verify(now.Add(-time.Second)) == nil || verify(review.ExpiresAt) == nil {
		t.Fatal("validity window")
	}
	prefix.Cursor++
	if verify(now) == nil {
		t.Fatal("wrong prefix length")
	}
	prefix.Cursor--
	prefix.Digest = hashBytes(nil)
	if verify(now) == nil {
		t.Fatal("different journal")
	}
	prefix.Digest = review.PrefixSHA256
	sig[0] ^= 1
	if verify(now) == nil {
		t.Fatal("altered signature")
	}
	sig[0] ^= 1
	prefix.Journal.Evidence.ReviewerSPKISHA256 = hashBytes(nil)
	if verify(now) == nil {
		t.Fatal("wrong reviewer")
	}
}

func TestProviderDiagnosticsAndExclusiveWrites(t *testing.T) {
	for _, phase := range []string{"pending", "dispatch", "confirmation"} {
		r, f := initialProviderFixture(t)
		if phase == "pending" {
			if err := f.create(providerEventPath(0, "pending"), "existing"); err != nil {
				t.Fatal(err)
			}
		}
		calls := 0
		err := executeInitialProviderFileProtocol(t.Context(), f, r, func(context.Context, initialProviderOperation) error { return nil }, func(context.Context, initialProviderOperation) error {
			calls++
			if phase == "dispatch" {
				return errors.New("sensitive daemon response")
			}
			return f.create(providerEventPath(0, "confirmed"), "existing")
		}, persistInitialProviderBoundFiles)
		diagnostic := InitialProviderDiagnostic(err)
		if !strings.Contains(diagnostic, "phase="+phase+" ") || strings.Contains(diagnostic, "sensitive") || !errors.Is(err, ErrBoundary) || (phase == "pending" && calls != 0) || calls > 1 {
			t.Fatal(phase, diagnostic, calls)
		}
		if _, e := f.root.Stat(providerEventPath(1, "pending")); !os.IsNotExist(e) {
			t.Fatal("advanced on write failure")
		}
	}
	_, f := initialProviderFixture(t)
	lock, err := lockProviderTransition(f)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if other, err := lockProviderTransition(f); err == nil {
		other.Close()
		t.Fatal("concurrent recovery")
	}
}

func TestProviderIngressStopPrecheck(t *testing.T) {
	spec, rows := topologyFixture()
	tracking := initialRuntimeTracking{}
	start, err := processStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	var defs [3]string
	for i := range rows {
		row := &rows[i]
		row.State.Status, row.State.StartedAt, row.State.Pid = "running", "2026-01-01T00:00:00Z", os.Getpid()
		tracking.OriginalStarted[i] = row.State.StartedAt
		tracking.Original.ContainerPIDs[i], tracking.Original.ContainerStarts[i] = os.Getpid(), start
		if err := json.Unmarshal([]byte(`{"NetworkSettings":{"Ports":{}}}`), row); err != nil {
			t.Fatal(err)
		}
		defs[i] = initialDefinitionHash(*row)
	}
	rows[2].State.Running, rows[2].State.Status, rows[2].State.Pid = false, "exited", 0
	slices.Reverse(rows[1].Mounts)
	d := restartDocker{client: &http.Client{Transport: inspectionRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			t.Fatal("unexpected effect")
		}
		for _, row := range rows {
			if r.URL.Path == "/containers/"+row.ID+"/json" {
				b, err := json.Marshal(row)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, err
			}
		}
		t.Fatal("unexpected endpoint")
		return nil, ErrBoundary
	})}}
	check := func(predicate string) {
		t.Helper()
		// Leave the network pin empty to stop just after all three container checks.
		err := initialInspectStep(t.Context(), &d, InitialProviderTransitionConfig{Boundary: spec}, defs, 1, &tracking)
		if InitialProviderDiagnostic(err) != "initial-provider step=1 phase=inspect predicate="+predicate {
			t.Fatal(err)
		}
	}
	check("internal-network")
	rows[2].State.StartedAt = "2026-01-02T00:00:00Z"
	check("ingress-start-time")
	rows[2].State.Restarting = true
	check("ingress-state")
	rows[1].Mounts[0].RW = !rows[1].Mounts[0].RW
	check("gateway-definition")
	tracking.Original.ContainerStarts[0]++
	check("stock-generation")
}
