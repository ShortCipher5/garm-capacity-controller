//go:build linux

package dirroster

import (
	"slices"
	"strings"
	"testing"
)

func fixture() Graph {
	h := func(c string) string { return strings.Repeat(c, 64) }
	g := Graph{Version: Version, PlanSHA256: h("1"), InstallationSHA256: h("2"), LineageID: h("3"),
		Host: "fixture", BootID: "11111111-2222-4333-8444-555555555555", HostIdentitySHA256: h("4"), PoolID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		HostReviewSHA256: h("5"), InventoryConfigSHA256: h("6"), EvidenceSHA256: h("7"),
		Reader:           ProcessRole{"/root/fixture/capacity-managed-garm", "/system.slice/reader.service", h("8")},
		Applier:          ProcessRole{"/root/fixture/capacity-ledger", "/system.slice/applier.service", h("9")},
		Collector:        ProcessRole{"/root/fixture/capacity-dir-lane-birth", "/system.slice/inventory.service", h("a")},
		ReaderRecipePath: "/root/fixture/reader.json", ReaderRecipeSHA256: h("b"), StockGeneration: h("c"), StockNetnsDevice: 4, StockNetnsInode: 10,
		ApplierSourcePath: "/run/fixture/ledger.db", ApplierIdentityPath: "/run/fixture/id.json", ApplierConfigPath: "/root/fixture/renewal.json", ApplierConfigSHA256: h("d"),
		ApplierOriginalPlanPath: "/root/fixture/plan.json", ApplierWitnessPath: "/root/fixture/witness.json", ApplierAuthorizationPath: "/root/fixture/auth.json",
		ApplierLedgerDevice: 5, ApplierLedgerInode: 12, ApplierIdentityDevice: 6, ApplierIdentityInode: 13,
		CollectorConfigPath: "/root/fixture/inventory.json", CollectorAuthorizationPath: "/root/fixture/auth.json",
		Nsenter: FilePin{"/usr/bin/nsenter", h("e")}, IP: FilePin{"/usr/bin/ip", h("f")}, NFT: FilePin{"/usr/sbin/nft", h("8")}}
	return g
}
func TestExactRecoveryGraph(t *testing.T) {
	g := fixture()
	if g.Validate() != nil || g.Digest() == "" {
		t.Fatal("valid closed graph")
	}
	original := g.Digest()
	for _, change := range []func(*Graph){
		func(p *Graph) { p.Version = "unknown" }, func(p *Graph) { p.Reader.Cgroup = p.Applier.Cgroup },
		func(p *Graph) { p.Reader.Executable = "/bin/sh" }, func(p *Graph) { p.IP.Executable = "/tmp/ip" },
		func(p *Graph) { p.Nsenter.Executable = "/tmp/nsenter" }, func(p *Graph) { p.StockNetnsInode = 0 },
		func(p *Graph) {
			p.ApplierIdentityInode = p.ApplierLedgerInode
			p.ApplierIdentityDevice = p.ApplierLedgerDevice
		},
		func(p *Graph) { p.ApplierAuthorizationPath = p.ApplierConfigPath }, func(p *Graph) { p.EvidenceSHA256 = "" },
	} {
		q := g
		change(&q)
		if q.Validate() == nil || q.Digest() != "" {
			t.Fatal("invalid graph accepted")
		}
	}
	q := g
	q.StockGeneration = strings.Repeat("a", 64)
	if q.Digest() == original {
		t.Fatal("generation not bound")
	}
	q = g
	q.ApplierAuthorizationPath = "/root/fixture/alternate-authority.json"
	if q.Validate() != nil || q.Digest() == original {
		t.Fatal("authorization path not bound")
	}
	for _, r := range []Role{ReaderRole, CollectorRole, ApplierRole} {
		args := g.MainArgs(r)
		if !g.MatchArgs(r, args) {
			t.Fatal(r)
		}
		bad := slices.Clone(args)
		bad[1] = "serve"
		if g.MatchArgs(r, bad) {
			t.Fatal("generic serve accepted", r)
		}
	}
	for _, r := range []Role{NsenterRole, IPRole, NFTRole} {
		for _, args := range g.HelperArgs(r) {
			if !g.MatchArgs(r, args) {
				t.Fatal(r)
			}
		}
		if g.MatchArgs(r, []string{"/usr/bin/nsenter", "--net=/proc/self/fd/3", "--", "/usr/sbin/nft", "-f", "-"}) {
			t.Fatal("helper mutation accepted")
		}
	}
	if role, sha, ok := g.Classify(g.Reader.Cgroup, g.NFT.Executable); !ok || role != NFTRole || sha != g.NFT.SHA256 {
		t.Fatal("exact helper not classified")
	}
	for _, group := range []string{g.Reader.Cgroup, g.Collector.Cgroup, g.Applier.Cgroup, g.Reader.Cgroup + "/child"} {
		if role, _, ok := g.Classify(group, "/bin/sh"); !ok || role != "" {
			t.Fatal("reserved group fallback", group)
		}
	}
	if _, _, ok := g.Classify("/system.slice/historical.service", "/bin/sh"); ok {
		t.Fatal("unrelated baseline captured")
	}
}
