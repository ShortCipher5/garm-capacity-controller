//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostTerminalTrustRecipeOnlyApprovedFields(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	p := admission.DIRRenewalPlan{PostTerminal: &admission.ProspectivePilotProof{}, PostTerminalTrustPins: []admission.PostTerminalTrustPin{{
		Role: "upstream-stock-ingress", Endpoint: "172.31.250.3:18443", PreviousConfigCertificatePath: "/fixture/old.pem", InstalledConfigCertificatePath: "/fixture/new.pem", Previous: "old-der", Installed: "new-der", PreviousIngressExpiresAt: now.Add(-time.Hour), IngressExpiresAt: now.Add(time.Hour),
	}}}
	old := map[string]any{"Controller": "original", "Upstream": "172.31.250.3:18443", "StockCertificate": "/fixture/old.pem", "StockFingerprint": "old-der", "ExpiresAt": now.Add(-time.Hour).Format(time.RFC3339), "Pending": true, "Scopes": []any{"repo-a", "repo-b"}}
	raw, _ := json.Marshal(old)
	updated, e := postTerminalTrustRecipe(raw, p)
	if e != nil {
		t.Fatal(e)
	}
	actual := updated.(map[string]any)
	if actual["StockCertificate"] != "/fixture/new.pem" || actual["StockFingerprint"] != "new-der" || actual["ExpiresAt"] != now.Add(time.Hour).Format(time.RFC3339) || actual["Pending"] != true || actual["Upstream"] != "172.31.250.3:18443" || actual["Controller"] != "original" {
		t.Fatal("unexpected recipe rewrite")
	}
	for _, field := range []string{"Upstream", "StockCertificate", "StockFingerprint", "ExpiresAt"} {
		prev := old[field]
		old[field] = "unrelated"
		bad, _ := json.Marshal(old)
		old[field] = prev
		if _, e = postTerminalTrustRecipe(bad, p); e == nil {
			t.Fatalf("mismatched old %s accepted", field)
		}
	}
	duplicate := []byte(`{"StockCertificate":"/fixture/old.pem","StockCertificate":"/fixture/old.pem","StockFingerprint":"old-der"}`)
	if _, e = postTerminalTrustRecipe(duplicate, p); e == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestPostTerminalRoleSourceExactJSONReference(t *testing.T) {
	doc, e := roleDocument([]byte(`{"tls":{"certificate":"/etc/role.pem","ca":"certs/ca.pem"},"nested":[{"cert":"other.pem"}]}`), nil)
	if e != nil {
		t.Fatal(e)
	}
	valid := admission.PostTerminalRoleSource{ConfigField: "/tls/certificate", CertificatePath: "/etc/role.pem"}
	if !roleSourceValue(doc, valid) {
		t.Fatal("actual reference rejected")
	}
	for _, bad := range []admission.PostTerminalRoleSource{
		{ConfigField: "/tls/phantom", CertificatePath: "/etc/role.pem"},
		{ConfigField: "/tls/ca", CertificatePath: "/etc/role.pem"},
		{ConfigField: "/tls/ca", CertificatePath: "/unsafe/certs/ca.pem", ConfigBaseDir: "/etc"},
		{ConfigField: "/nested/00/cert", CertificatePath: "/etc/other.pem", ConfigBaseDir: "/etc"},
	} {
		if roleSourceValue(doc, bad) {
			t.Fatalf("phantom reference accepted: %+v", bad)
		}
	}
	if !roleSourceValue(doc, admission.PostTerminalRoleSource{ConfigField: "/tls/ca", CertificatePath: "/etc/certs/ca.pem", ConfigBaseDir: "/etc"}) {
		t.Fatal("valid explicit relative base rejected")
	}
}

func TestPostTerminalRoleSourceSnapshotAliasBound(t *testing.T) {
	d := t.TempDir()
	old := filepath.Join(d, "old.json")
	raw := []byte(`{"tls":{"certificate":"/etc/role.pem","ca":"/etc/root.pem"}}`)
	if e := os.WriteFile(old, raw, 0600); e != nil {
		t.Fatal(e)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	c := renewalConfig{Files: map[string]roleFiles{"exact": {Previous: old, Installed: old}}, PostTerminalRoleSources: []admission.PostTerminalRoleSource{{SnapshotAlias: "exact", Source: "fixture", ConfigSHA256: hash, ConfigField: "/tls/certificate", CertificatePath: "/etc/role.pem"}}}
	hashes := map[string][2]string{"exact": {hash, hash}}
	if !c.verifyRoleSourceSnapshots(hashes) {
		t.Fatal("actual configured source rejected")
	}
	c.PostTerminalRoleSources[0].SnapshotAlias = "unrelated"
	if c.verifyRoleSourceSnapshots(hashes) {
		t.Fatal("unrelated alias accepted")
	}
	c.PostTerminalRoleSources[0].SnapshotAlias = "exact"
	c.PostTerminalRoleSources[0].ConfigField = "/tls/nonexistent"
	if c.verifyRoleSourceSnapshots(hashes) {
		t.Fatal("phantom path accepted from actual hashed file")
	}
}

func TestPostTerminalExplicitBoundedProofInput(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "proof.json")
	var decoded map[string]string
	put := func(size int) {
		t.Helper()
		if e := os.WriteFile(path, []byte(`{"proof":"`+strings.Repeat("x", size)+`"}`), 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(2 << 20)
	if privateJSON(path, &decoded) {
		t.Fatal("legacy limit broadened")
	}
	if !privateJSONBound(path, &decoded, admission.PostTerminalProofMaxBytes) || len(decoded["proof"]) != 2<<20 {
		t.Fatal("explicit bounded post-terminal proof rejected")
	}
	put(admission.PostTerminalProofMaxBytes)
	if privateJSONBound(path, &decoded, admission.PostTerminalProofMaxBytes) {
		t.Fatal("oversize post-terminal input accepted")
	}
}
