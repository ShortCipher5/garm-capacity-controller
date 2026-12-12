package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostRosterReloadChecksGenerationAndProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roster")
	cfg := writerFleetDashboardConfig{HostRosterFile: path, EnrollmentDir: t.TempDir()}
	read := cfg.hostRoster(4)
	for _, tc := range []struct {
		data  string
		valid bool
	}{
		{`{"writer_generation":4,"hosts":{}}`, true},
		{`{"writer_generation":3,"hosts":{}}`, false},
		{`{"writer_generation":4,"hosts":null}`, false},
		{`{"writer_generation":4,"hosts":{},"hosts":{}}`, false},
		{`{"writer_generation":4,"hosts":{},"ssh_key_files":{}}`, false},
		{`{"writer_generation":4,"hosts":{}}`, true},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := read(); (err == nil) != tc.valid {
			t.Fatalf("roster accepted=%t, want %t", err == nil, tc.valid)
		}
	}
	cfg.EnrollmentDir = filepath.Dir(path)
	if _, err := cfg.hostRoster(4)(); err == nil {
		t.Fatal("enrollment directory supplied observation trust")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := read(); err == nil {
		t.Fatal("unprotected roster accepted")
	}
}
