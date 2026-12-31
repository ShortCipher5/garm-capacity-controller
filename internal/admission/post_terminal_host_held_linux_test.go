//go:build linux

package admission

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func hostHeldFixture() DIRRenewalPlan {
	digest := func(s string) string { return evidenceDigest([]byte(s)) }
	p := DIRRenewalPlan{PostTerminal: &ProspectivePilotProof{}, PostTerminalHeldGateway: &PostTerminalHeldGatewayReview{}, PostTerminalRoleRoster: map[string]string{}}
	for i, host := range []string{"host-a", "host-b"} {
		pool := fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i+1)
		boot := fmt.Sprintf("00000000-0000-4000-8000-00000000001%d", i+1)
		b := Tier1BirthScope{Scope: dircommission.Scope{PoolID: pool, Host: host, HostIdentitySHA256: digest(host)}, BootID: boot, ReceiptSHA256: digest(host + "receipt")}
		p.Original.Spec.BirthScopes = append(p.Original.Spec.BirthScopes, b)
		p.PostTerminal.BirthScopes = append(p.PostTerminal.BirthScopes, ProspectivePilotScope{Host: host, PoolID: pool, BirthReceiptSHA256: b.ReceiptSHA256})
		for role, path := range hostHeldObserverRecords(host) {
			pin := RenewalPin{Role: role, Previous: digest(role + "old"), Installed: digest(role + "new"), PreviousCA: digest(role + "ca"), InstalledCA: digest(role + "ca"), LeafKey: digest(role + "spki")}
			p.Pins = append(p.Pins, pin)
			p.PostTerminalRoleRoster[role] = pin.Previous
			family := strings.TrimPrefix(strings.Split(path, "/")[2], "observer-")
			base := "/etc/garm-dir-observer-" + family + "/tls-pilot-25290ba6/" + strings.TrimPrefix(role, "external-client/")
			for _, kind := range []string{"leaf", "issuer"} {
				field, cert, der := path+"/tls/certificate", base+".pem", pin.Previous
				if kind == "issuer" {
					field, cert, der = path+"/tls/ca", base+".ca.pem", pin.PreviousCA
				}
				p.PostTerminalRoleSources = append(p.PostTerminalRoleSources, PostTerminalRoleSource{Role: role, Kind: kind, Reference: HostHeldObserverReference, Source: host, SnapshotAlias: "host-held/" + pool, ConfigField: field, CertificatePath: cert, ConfigSHA256: digest(host + "manifest"), PreviousDER: der, SourceBootID: boot, SourceHostIdentitySHA256: b.Scope.HostIdentitySHA256})
			}
		}
	}
	slices.SortFunc(p.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	return p
}

func TestPostTerminalHostHeldObserverNativeCoverage(t *testing.T) {
	p := hostHeldFixture()
	if !p.validPostTerminalRoleSources() || !p.validHostHeldObserverSources() {
		t.Fatal("genuine host-bound pair rejected")
	}
	for name, mutate := range map[string]func(*DIRRenewalPlan){
		"missing":            func(q *DIRRenewalPlan) { q.PostTerminalRoleSources = q.PostTerminalRoleSources[1:] },
		"unknown-role":       func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].Role = "external-client/unrelated" },
		"unknown-reference":  func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].Reference = "unrelated" },
		"generic-laundering": func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].Reference = "" },
		"generic-cleared": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].Reference = ""
			q.PostTerminalRoleSources[0].SourceBootID = ""
			q.PostTerminalRoleSources[0].SourceHostIdentitySHA256 = ""
		},
		"wrong-nested-path": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].CertificatePath = strings.Replace(q.PostTerminalRoleSources[0].CertificatePath, "/tls-pilot-25290ba6/", "/tls-pilot-25290ba6/nested/", 1)
		},
		"shared-manifest-digest": func(q *DIRRenewalPlan) {
			for i := range q.PostTerminalRoleSources {
				q.PostTerminalRoleSources[i].ConfigSHA256 = q.PostTerminalRoleSources[0].ConfigSHA256
			}
		},
		"wrong-host": func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].Source = "host-b" },
		"wrong-boot": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].SourceBootID = q.Original.Spec.BirthScopes[1].BootID
		},
		"wrong-identity": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].SourceHostIdentitySHA256 = evidenceDigest([]byte("other"))
		},
		"wrong-alias": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].SnapshotAlias = "host-held/" + q.Original.Spec.BirthScopes[1].Scope.PoolID
		},
		"wrong-pointer": func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].ConfigField = "/other" },
		"wrong-path":    func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].CertificatePath = "/tmp/unrelated.pem" },
		"wrong-der":     func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].PreviousDER = evidenceDigest([]byte("other")) },
		"wrong-spki": func(q *DIRRenewalPlan) {
			for i := range q.Pins {
				if q.Pins[i].Role == q.PostTerminalRoleSources[0].Role {
					q.Pins[i].LeafKey = ""
				}
			}
		},
		"mixed-identity": func(q *DIRRenewalPlan) { q.PostTerminalRoleSources[0].ConfigSHA256 = evidenceDigest([]byte("other")) },
		"duplicate": func(q *DIRRenewalPlan) {
			q.PostTerminalRoleSources = append(q.PostTerminalRoleSources, q.PostTerminalRoleSources[0])
		},
		"no-review": func(q *DIRRenewalPlan) { q.PostTerminalHeldGateway = nil },
		"wrong-prior": func(q *DIRRenewalPlan) {
			q.PostTerminal.BirthScopes[0].BirthReceiptSHA256 = evidenceDigest([]byte("other"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(p)
			var q DIRRenewalPlan
			if err := json.Unmarshal(raw, &q); err != nil {
				t.Fatal(err)
			}
			mutate(&q)
			slices.SortFunc(q.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
			if q.validPostTerminalRoleSources() {
				t.Fatal("invalid held source accepted")
			}
		})
	}
	a := PostTerminalRoleSourcesDigest(p.PostTerminalRoleSources)
	p.PostTerminalRoleSources[0].SourceBootID = "different"
	if a == PostTerminalRoleSourcesDigest(p.PostTerminalRoleSources) {
		t.Fatal("boot metadata not signed")
	}
	a = PostTerminalRoleSourcesDigest(p.PostTerminalRoleSources)
	p.PostTerminalRoleSources[0].SourceHostIdentitySHA256 = evidenceDigest([]byte("different"))
	if a == PostTerminalRoleSourcesDigest(p.PostTerminalRoleSources) {
		t.Fatal("host identity metadata not signed")
	}
}
