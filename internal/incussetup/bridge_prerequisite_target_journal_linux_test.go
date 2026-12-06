//go:build linux && go1.26

package incussetup

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestBridgeTargetJournalHoldsNewAttemptsAfterOwnerRestart(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	plan := strings.Repeat("c", 64)
	started := BridgePrerequisiteApplyStatement{Protocol: bridgeInstallApprovalProtocol, AttemptSHA256: a, PlanSHA256: plan, BeforeStatusSHA256: strings.Repeat("d", 64)}
	openRecord, _ := json.Marshal(started)
	closure := BridgePrerequisiteApplyResult{State: BridgeApplyVerifiedFiniteClosure, AttemptSHA256: a, PlanSHA256: plan, AfterStatusSHA256: strings.Repeat("e", 64)}
	openClosure, _ := json.Marshal(closure)
	closure.ClosureSHA256 = bridgeInstallClosureDigest(started, openClosure)
	closedRecord, _ := json.Marshal(closure)
	records := map[string][]byte{}
	read := func(name string) ([]byte, error) {
		data, ok := records[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return data, nil
	}
	check := func(label string, want bool) {
		t.Helper()
		names := make([]string, 0, len(records))
		for name := range records {
			names = append(names, name)
		}
		// A completely new context and no process-local ownership state.
		if got := bridgeInstallJournalClosed(context.Background(), names, read); got != want {
			t.Fatalf("%s: got %v want %v", label, got, want)
		}
	}
	check("empty original journal", true)
	records[a+".started"] = openRecord
	check("lost original acknowledgment; no different attempt may run", false)
	records[a+".closed"] = []byte("{}")
	check("malformed claimed closure", false)
	records[a+".closed"] = closedRecord
	check("finite exact closure permits later unrelated attempt", true)
	records[b+".started"] = openRecord
	check("second intent or wrong entry name remains held", false)
	if got, err := bridgeInspectRetainedInstall(context.Background(), started, read); err != nil || got != closure {
		t.Fatalf("exact original receipt unavailable during later hold: %+v %v", got, err)
	}
	records[b+".closed"] = closedRecord
	check("an old closure under a new attempt does not substitute", false)
	delete(records, b+".started")
	check("orphan closure cannot be ignored", false)
	delete(records, b+".closed")
	records["unknown"] = []byte("unexpected")
	check("unknown journal record", false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if bridgeInstallJournalClosed(ctx, nil, read) || bridgeInstallJournalClosed(context.Background(), make([]string, bridgeInstallJournalMaxEntries-1), read) {
		t.Fatal("unbounded or expired journal inspection accepted")
	}
}
