package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestManagedWriterRejectsCrossRoleSPKIReuse(t *testing.T) {
	cert := func(key, der string) *x509.Certificate {
		return &x509.Certificate{Raw: []byte(der), RawSubjectPublicKeyInfo: []byte(key)}
	}
	if !separateRoleKeys(cert("client", "a"), cert("proxy", "b"), cert("stock", "c")) {
		t.Fatal("separate keys rejected")
	}
	for _, set := range [][3]*x509.Certificate{{cert("same", "a"), cert("same", "b"), cert("stock", "c")}, {cert("same", "a"), cert("proxy", "b"), cert("same", "c")}, {cert("client", "a"), cert("same", "b"), cert("same", "c")}, {nil, cert("proxy", "b"), cert("stock", "c")}} {
		if separateRoleKeys(set[0], set[1], set[2]) {
			t.Fatal("different certificate bypassed key role separation")
		}
	}
}

func TestReadOnlyConfigurationOptIn(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    bool
		invalid bool
	}{
		{`{}`, false, false}, {`{"read_only":false}`, false, false}, {`{"read_only":true}`, true, false}, {`{"read_only":"true"}`, false, true},
	} {
		var c configuration
		err := json.Unmarshal([]byte(tc.raw), &c)
		if (err != nil) != tc.invalid || err == nil && c.ReadOnly != tc.want {
			t.Fatalf("%s: %v %+v", tc.raw, err, c)
		}
	}
}

func TestManagedWriterLocalCustodyDiagnosticsDoNotDiscloseStatePath(t *testing.T) {
	for _, tc := range []struct {
		err      error
		contains string
	}{
		{garmmanagement.ErrWriterCustodyBusy, "another local owner"},
		{garmmanagement.ErrWriterCheckpointMismatch, "retained checkpoint"},
		{garmmanagement.ErrWriterCustodyUnavailable, "without repinning or enabling writes"},
	} {
		msg := managedWriterRefusal(fmt.Errorf("sensitive source name: %w", tc.err))
		if !strings.Contains(msg, tc.contains) || strings.Contains(msg, "sensitive") {
			t.Fatal(msg)
		}
	}
	if configOutsideJournalStorage("/protected/journal/restore/writer.json", "/protected/journal/settings.db") || !configOutsideJournalStorage("/protected/supervisor/writer.json", "/protected/journal/settings.db") {
		t.Fatal("local config joined journal restore scope or refused separate location")
	}
}
