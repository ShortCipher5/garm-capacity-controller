//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func TestPostTerminalHostHeldObserverFilePair(t *testing.T) {
	c := renewalConfig{PostTerminal: &admission.ProspectivePilotProof{}, PostTerminalHeldGateway: &heldGatewayConfig{}, Files: map[string]roleFiles{}}
	p := admission.DIRRenewalPlan{PostTerminal: c.PostTerminal, PostTerminalHeldGateway: &c.PostTerminalHeldGateway.Review}
	d := func(s string) string { return bytesDigest([]byte(s)) }
	hashes := map[string][2]string{}
	root := t.TempDir()
	docs := map[string][]byte{}
	for i, host := range []string{"host-a", "host-b"} {
		short := strings.TrimPrefix(host, "host-")
		pool := fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i+1)
		boot := fmt.Sprintf("00000000-0000-4000-8000-00000000001%d", i+1)
		b := admission.Tier1BirthScope{Scope: dircommission.Scope{Host: host, PoolID: pool, HostIdentitySHA256: d(host)}, BootID: boot, ReceiptSHA256: d(host + "receipt")}
		p.Original.Spec.BirthScopes = append(p.Original.Spec.BirthScopes, b)
		p.PostTerminal.BirthScopes = append(p.PostTerminal.BirthScopes, admission.ProspectivePilotScope{Host: host, PoolID: pool, BirthReceiptSHA256: b.ReceiptSHA256})
		roles := map[string]any{}
		alias := "host-held/" + pool
		var refs []admission.PostTerminalRoleSource
		for family, name := range map[string]string{"exclusion": "exclusion-observer-", "native-keeper": "native-keeper-reader-", "storage-keeper": "storage-keeper-reader-"} {
			id := name + short
			role := "external-client/" + id
			pin := admission.RenewalPin{Role: role, Previous: d(id + "old"), Installed: d(id + "new"), PreviousCA: d(id + "ca"), InstalledCA: d(id + "ca"), LeafKey: d(id + "key")}
			p.Pins = append(p.Pins, pin)
			base := "/etc/garm-dir-observer-" + family + "/tls-pilot-25290ba6/" + id
			group := "observer-" + family
			roles[group] = map[string]any{id: map[string]any{"leaf_sha256": pin.Previous, "spki_sha256": pin.LeafKey, "purpose": "sslclient", "tls": map[string]any{"certificate": base + ".pem", "ca": base + ".ca.pem", "key": base + ".key"}}}
			record := "/roles/" + group + "/" + id
			for _, kind := range []string{"leaf", "issuer"} {
				field, cert, der := record+"/tls/certificate", base+".pem", pin.Previous
				if kind == "issuer" {
					field, cert, der = record+"/tls/ca", base+".ca.pem", pin.PreviousCA
				}
				refs = append(refs, admission.PostTerminalRoleSource{Role: role, Kind: kind, Source: host, SnapshotAlias: alias, ConfigField: field, CertificatePath: cert, PreviousDER: der, Reference: admission.HostHeldObserverReference, SourceBootID: boot, SourceHostIdentitySHA256: b.Scope.HostIdentitySHA256})
			}
		}
		raw, _ := json.Marshal(map[string]any{"host": short, "status": "held-local-role-tls-not-activated", "roles": roles})
		docs[alias] = raw
		for j := range refs {
			refs[j].ConfigSHA256 = bytesDigest(raw)
		}
		p.PostTerminalRoleSources = append(p.PostTerminalRoleSources, refs...)
		path := filepath.Join(root, "host-"+short+".json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		c.Files[alias] = roleFiles{Previous: path, Installed: path}
		hashes[alias] = [2]string{bytesDigest(raw), bytesDigest(raw)}
	}
	p.InstallationSHA = renewalHash(hashes)
	c.PostTerminalRoleSources = p.PostTerminalRoleSources
	if !c.verifyRoleSourceSnapshots(hashes) || c.checkFiles(p, nil) != nil {
		t.Fatal("valid immutable pair rejected")
	}
	for _, pin := range p.Pins {
		if !c.hasHeldHostObserverSourcePair(pin.Role) {
			t.Fatal("typed role coverage not recognized")
		}
	}
	for alias, raw := range docs {
		if !c.checkHeldHostObserverManifest(alias, raw, raw, p) {
			t.Fatal("valid manifest rejected")
		}
		if c.checkHeldHostObserverManifest(alias, raw, append(append([]byte(nil), raw...), ' '), p) {
			t.Fatal("modified historical bytes accepted")
		}
		for _, alter := range []func([]byte) []byte{
			func(x []byte) []byte {
				return []byte(strings.Replace(string(x), "held-local-role-tls-not-activated", "other", 1))
			},
			func(x []byte) []byte { return []byte(strings.Replace(string(x), "sslclient", "sslserver", 1)) },
			func(x []byte) []byte {
				return []byte(strings.Replace(string(x), "\"spki_sha256\":\"", "\"spki_sha256\":\"bad", 1))
			},
			func(x []byte) []byte {
				return []byte(strings.Replace(string(x), "\"leaf_sha256\":\"", "\"leaf_sha256\":\"bad", 1))
			},
			func(x []byte) []byte {
				return []byte(strings.Replace(string(x), "\"host\":", "\"HOST\":\"x\",\"host\":", 1))
			},
		} {
			next := alter(raw)
			q := p
			q.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), p.PostTerminalRoleSources...)
			// Reseal the source digest, so structural checks are exercised.
			for i := range q.PostTerminalRoleSources {
				if q.PostTerminalRoleSources[i].SnapshotAlias == alias {
					q.PostTerminalRoleSources[i].ConfigSHA256 = bytesDigest(next)
				}
			}
			if c.checkHeldHostObserverManifest(alias, next, next, q) {
				t.Fatal("altered held role accepted")
			}
		}
		changes := map[string]string{}
		for _, pin := range p.Pins {
			changes[pin.Previous] = pin.Installed
		}
		if _, err := roleDocument(raw, changes); err == nil {
			t.Fatal("generic rewrite allowed historical leaf_sha256")
		}
	}
}
