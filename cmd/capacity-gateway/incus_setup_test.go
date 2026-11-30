package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

func TestIncusSetupRejectsAliasedHostPinsAndOtherRoles(t *testing.T) {
	a := registrationStartupFixture(t)
	files := a.NativeRegistration.AdminCredentialFiles
	key, err := sshinventory.PrivateKeyFiles(files)(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, hp, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hp)
	if err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(t.TempDir(), "setup-token")
	if err := os.WriteFile(tok, []byte(strings.Repeat("9", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	entry := incusSetupEntry{Target: incussetup.Target{Address: "192.0.2.1", Port: 22, User: "setup", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(host.PublicKey()))), AdminFingerprint: ssh.FingerprintSHA256(key.PublicKey())}, Alias: "admin"}
	a.IncusSetup = &incusSetupConfiguration{TokenFile: tok, Credentials: files, Targets: map[string]incusSetupEntry{"target-one": entry}}
	if targets, _, err := loadIncusSetup(a); err != nil || len(targets) != 1 {
		t.Fatal("valid offline configuration", err)
	}
	other := entry
	other.Target.HostKey += " comment"
	other.Target.Address = "192.0.2.2"
	a.IncusSetup.Targets["target-two"] = other
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("same pinned host used under two target IDs")
	}
	delete(a.IncusSetup.Targets, "target-two")
	entry.Target.User = "garm-inventory"
	a.IncusSetup.Targets["target-one"] = entry
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("restricted polling account elevated")
	}
	entry.Target.User = "setup"
	a.IncusSetup.Targets["target-one"] = entry
	a.IncusSetup.TokenFile = a.NativeRegistration.PlanningTokenFile
	if _, _, err := loadIncusSetup(a); err == nil {
		t.Fatal("planning credential authorizes host installation")
	}
}
