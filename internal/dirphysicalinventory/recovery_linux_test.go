//go:build linux

package dirphysicalinventory

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func recoveryFixture() dirroster.Graph {
	d := strings.Repeat("a", 64)
	return dirroster.Graph{Version: dirroster.Version, PlanSHA256: d, InstallationSHA256: d, LineageID: d, Host: "fixture", BootID: "11111111-2222-4333-8444-555555555555", HostIdentitySHA256: d, PoolID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", HostReviewSHA256: d, InventoryConfigSHA256: d, EvidenceSHA256: d,
		Reader:           dirroster.ProcessRole{Executable: "/root/fixture/capacity-managed-garm", Cgroup: "/system.slice/reader.service", SHA256: d},
		Applier:          dirroster.ProcessRole{Executable: "/root/fixture/capacity-ledger", Cgroup: "/system.slice/applier.service", SHA256: d},
		Collector:        dirroster.ProcessRole{Executable: "/root/fixture/capacity-dir-lane-birth", Cgroup: "/system.slice/inventory.service", SHA256: d},
		ReaderRecipePath: "/root/fixture/reader.json", ReaderRecipeSHA256: d, StockGeneration: d, StockNetnsDevice: 4, StockNetnsInode: 10,
		ApplierSourcePath: "/run/fixture/ledger.db", ApplierIdentityPath: "/run/fixture/id.json", ApplierConfigPath: "/root/fixture/renewal.json", ApplierConfigSHA256: d, ApplierOriginalPlanPath: "/root/fixture/plan.json", ApplierWitnessPath: "/root/fixture/witness.json", ApplierAuthorizationPath: "/root/fixture/auth.json", ApplierLedgerDevice: 5, ApplierLedgerInode: 12, ApplierIdentityDevice: 6, ApplierIdentityInode: 13, CollectorConfigPath: "/root/fixture/inventory.json", CollectorAuthorizationPath: "/root/fixture/auth.json",
		Nsenter: dirroster.FilePin{Executable: "/usr/bin/nsenter", SHA256: d}, IP: dirroster.FilePin{Executable: "/usr/bin/ip", SHA256: d}, NFT: dirroster.FilePin{Executable: "/usr/sbin/nft", SHA256: d}}
}
func TestRecoveryEvidenceStableMainRoles(t *testing.T) {
	makeScan := func() *recoveryScan {
		s := newRecoveryScan(recoveryFixture())
		a := strings.Repeat("a", 64)
		s.main[dirroster.CollectorRole] = recoveryProcess{Role: dirroster.CollectorRole, PID: os.Getpid(), Start: "100", AuthorizationSHA256: a}
		s.main[dirroster.ReaderRole] = recoveryProcess{Role: dirroster.ReaderRole, PID: 2000, Start: "110", PIDNamespace: "pid:[42]"}
		s.main[dirroster.ApplierRole] = recoveryProcess{Role: dirroster.ApplierRole, PID: 3000, Start: "120", AuthorizationSHA256: a}
		return s
	}
	a, b := makeScan(), makeScan()
	a.helpers[4000] = recoveryProcess{Role: dirroster.NFTRole, PID: 4000, ParentPID: 2000, Start: "130", PIDNamespace: "pid:[42]"}
	b.helpers[5000] = recoveryProcess{Role: dirroster.IPRole, PID: 5000, ParentPID: 2000, Start: "140", PIDNamespace: "pid:[42]"}
	if a.finish() != nil || b.finish() != nil || recoveryEvidence(a, b) == "" {
		t.Fatal("fresh exact graph rejected")
	}
	q := b.helpers[5000]
	q.ParentPID = 999
	b.helpers[5000] = q
	if b.finish() == nil {
		t.Fatal("orphan helper admitted")
	}
	b = makeScan()
	q = b.main[dirroster.ApplierRole]
	q.Start = "121"
	b.main[dirroster.ApplierRole] = q
	if recoveryEvidence(a, b) != "" {
		t.Fatal("changed main generation admitted")
	}
	b = makeScan()
	q = b.main[dirroster.ApplierRole]
	q.AuthorizationSHA256 = "wrong"
	b.main[dirroster.ApplierRole] = q
	if b.finish() == nil {
		t.Fatal("different owner authorizations admitted")
	}
	b = makeScan()
	delete(b.main, dirroster.ReaderRole)
	if b.finish() == nil || recoveryEvidence(a, b) != "" {
		t.Fatal("missing main role admitted")
	}
}
func TestRecoveryMappedRootRejectsSymlink(t *testing.T) {
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "file"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("file", filepath.Join(d, "alias")); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if _, e = rootFile(root, "/file"); e != nil {
		t.Fatal(e)
	}
	if _, e = rootFile(root, "/alias"); e == nil {
		t.Fatal("symlink accepted")
	}
}
