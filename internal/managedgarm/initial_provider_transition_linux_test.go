package managedgarm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

const emptyInitialJobs = `{"total_count":0,"pages":0,"current_page":1,"next_page":null,"previous_page":null,"results":[]}`

func TestInitialStockZeroRequiresAllCollectionsAndUnfilteredJobHistory(t *testing.T) {
	const jobPath = initialJobsPath
	const scalePath = initialScaleSetJobsPath
	var paths []string
	get := func(path string) ([]byte, error) {
		paths = append(paths, path)
		if path == jobPath || path == scalePath {
			return []byte(emptyInitialJobs), nil
		}
		return []byte("[]"), nil
	}
	if err := initialStockResourcesEmpty(get); err != nil || len(paths) != 11 || paths[len(paths)-1] != scalePath {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	for _, failing := range paths {
		t.Run(failing, func(t *testing.T) {
			for _, invalid := range []string{"null", `[{}]`, `{}`, `[] trailing`} {
				err := initialStockResourcesEmpty(func(path string) ([]byte, error) {
					if path == failing {
						if invalid == "null" && (path == "/api/v1/github/credentials" || path == "/api/v1/gitea/credentials") {
							return []byte(`[{"id":1}]`), nil
						}
						return []byte(invalid), nil
					}
					if path == jobPath || path == scalePath {
						return []byte(emptyInitialJobs), nil
					}
					return []byte("[]"), nil
				})
				if err == nil {
					t.Fatal("accepted", failing, invalid)
				}
			}
			if initialStockResourcesEmpty(func(path string) ([]byte, error) {
				if path == failing {
					return nil, errors.New("unavailable")
				}
				if path == jobPath || path == scalePath {
					return []byte(emptyInitialJobs), nil
				}
				return []byte("[]"), nil
			}) == nil {
				t.Fatal("accepted unavailable collection")
			}
		})
	}
	for _, invalid := range []string{"[]", `{"total_count":0,"pages":0,"current_page":1,"results":null}`, `{"total_count":2,"pages":0,"current_page":1,"results":[]}`, `{"total_count":0,"pages":1,"current_page":1,"results":[]}`, `{"total_count":0,"pages":0,"current_page":1,"next_page":2,"results":[]}`, `{"total_count":2,"total_count":0,"pages":0,"current_page":1,"results":[]}`, `{"Total_count":0,"pages":0,"current_page":1,"results":[]}`} {
		if initialStockResourcesEmpty(func(path string) ([]byte, error) {
			if path == jobPath || path == scalePath {
				return []byte(invalid), nil
			}
			return []byte("[]"), nil
		}) == nil {
			t.Fatal("accepted incomplete jobs", invalid)
		}
	}
}

func initialProviderFixture(t *testing.T) (initialProviderJournal, *bootstrapFiles) {
	t.Helper()
	files := bootstrapFixture(t)
	spec, _ := topologyFixture()
	spec.RequireUnpublishedIngress = true
	spec.GuardedDirStagedGateway = true
	spec.AdminSecretDirectory = files.root.Name()
	calls := 0
	record, _, err := bootstrapProtocol(context.Background(), files, spec.GarmID, bootstrapResponder(&calls, false))
	if err != nil {
		t.Fatal(err)
	}
	stock := initialStockZeroObservation{StockID: spec.GarmID, ControllerUUID: record.ControllerID, PID: 123, ProcessStart: 2, Namespace: "/proc/123/ns/net"}
	r, err := newInitialProviderJournal(spec, stock)
	if err != nil {
		t.Fatal(err)
	}
	return r, files
}

func TestInitialProviderJournalNoReorderingOrPendingReplay(t *testing.T) {
	spec, _ := topologyFixture()
	spec.RequireUnpublishedIngress = true
	spec.GuardedDirStagedGateway = true
	r, err := newInitialProviderJournal(spec, initialStockZeroObservation{StockID: spec.GarmID, ControllerUUID: "22222222-2222-4222-8222-222222222222", PID: 123, ProcessStart: 2, Namespace: "/proc/123/ns/net"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Operations) != 7 || r.Operations[3].Kind != "install-sealed-provider-config" || r.Operations[0].Kind != "stop" || r.Operations[4].Kind != "start" {
		t.Fatal(r.Operations)
	}
	if _, err := initialProviderPending(r, r.Operations[3]); err == nil {
		t.Fatal("install before stops accepted")
	}
	for _, op := range r.Operations {
		pending, err := initialProviderPending(r, op)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := initialProviderPending(pending, op); err == nil {
			t.Fatal("pending replay")
		}
		if _, err := initialProviderConfirmed(r, op); err == nil {
			t.Fatal("unstarted confirmation")
		}
		r, err = initialProviderConfirmed(pending, op)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := initialProviderPending(r, r.Operations[0]); err == nil {
		t.Fatal("completed replay")
	}
}
func TestInitialProviderJournalPartialOutcomesNeverRetry(t *testing.T) {
	for stoppedAt := 0; stoppedAt < 7; stoppedAt++ {
		t.Run(fmt.Sprint(stoppedAt), func(t *testing.T) {
			r, files := initialProviderFixture(t)
			calls := 0
			check := func(context.Context, initialProviderOperation) error { return nil }
			effect := func(_ context.Context, _ initialProviderOperation) error {
				calls++
				if calls == stoppedAt+1 {
					return errors.New("lost reply")
				}
				return nil
			}
			if executeInitialProviderFileProtocol(context.Background(), files, r, check, effect, persistInitialProviderBoundFiles) == nil || calls != stoppedAt+1 {
				t.Fatal("bad partial result", calls)
			}
			if _, err := files.root.Stat(fmt.Sprintf("initial-provider-transition-%d-pending.json", stoppedAt)); err != nil {
				t.Fatal(err)
			}
			if _, err := files.root.Stat(fmt.Sprintf("initial-provider-transition-%d-confirmed.json", stoppedAt)); !os.IsNotExist(err) {
				t.Fatal("false confirmation", err)
			}
			if executeInitialProviderFileProtocol(context.Background(), files, r, check, effect, persistInitialProviderBoundFiles) == nil || calls != stoppedAt+1 {
				t.Fatal("ambiguous effect replayed", calls)
			}
		})
	}
}
func TestInitialProviderJournalRejectsDifferentBootstrap(t *testing.T) {
	r, files := initialProviderFixture(t)
	r.Stock.ControllerUUID = "11111111-1111-4111-8111-111111111111"
	if persistInitialProviderBoundFiles(files, r) == nil {
		t.Fatal("wrong controller accepted")
	}
	r.Stock.StockID = strings.Repeat("f", 64)
	if persistInitialProviderBoundFiles(files, r) == nil {
		t.Fatal("wrong stock accepted")
	}
	if _, err := files.root.Stat("initial-provider-transition-intent.json"); !os.IsNotExist(err) {
		t.Fatal("invalid intent persisted", err)
	}
}

func TestInitialProviderJournalProductionRootGate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("non-root refusal fixture")
	}
	r, files := initialProviderFixture(t)
	if persistInitialProviderIntent(files, r) == nil {
		t.Fatal("non-root production journal accepted")
	}
	if _, err := files.root.Stat("initial-provider-transition-intent.json"); !os.IsNotExist(err) {
		t.Fatal("non-root intent persisted", err)
	}
}
