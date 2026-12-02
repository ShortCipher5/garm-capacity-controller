package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestStockRepositoryConfigurationRequiresAllOptInsAndRoleSeparation(t *testing.T) {
	v := &stockRepositoryConfig{
		Recipe:         garmapi.StockRepositoryRecipe{ControllerID: "11111111-2222-4333-8444-555555555555", CredentialID: 3, CredentialName: "fixture-app", EndpointName: "github.com"},
		RecipeRevision: strings.Repeat("a", 64), BudgetRevision: strings.Repeat("b", 64), StockRelease: "v0.2.2",
		WebhookSecretFile: "/private/webhook", WebhookPreprovisioned: true,
		Pool: &garmmanagement.StockRepositoryPoolRecipe{GroupID: "22222222-2222-4222-8222-222222222222", Spec: garmapi.DisabledPoolSpec{ProviderName: "capacity", MaxRunners: 2, Image: "linux", Flavor: "small", Arch: "amd64", Tags: []string{"linux"}, TemplateID: 3}},
	}
	a := &adminConfiguration{TokenFile: "/private/read", ManagementTokenFile: "/private/write", EnableExperimentalManagement: true, EnableExperimentalGarmManagement: true, RepositoryCatalog: &repositoryCatalogConfig{InstallationTokenFile: "/private/github"},
		GarmManagement: &garmManagementConfiguration{StockRepository: v, QualifiedAdmissionRouting: true, ExclusiveSettingsWriter: true, TokenFile: "/private/garm", Providers: []string{"capacity"}}}
	if e := stockRepositoryConfiguration(a); e != nil {
		t.Fatal(e)
	}
	v.Pool.WorkflowLabels = []string{"self-hosted", "linux"}
	if e := stockRepositoryConfiguration(a); e == nil {
		t.Fatal("accepted pool that omits a reviewed workflow label")
	}
	v.Pool.Spec.Tags = []string{"self-hosted", "linux", "extra"}
	if e := stockRepositoryConfiguration(a); e != nil {
		t.Fatal("complete reviewed labels should be accepted", e)
	}
	a.GarmManagement.ManagedSupervisor = true
	if e := stockRepositoryConfiguration(a); e == nil {
		t.Fatal("opted in through incompatible supervisor")
	}
	a.GarmManagement.ManagedSupervisor = false
	v.WebhookSecretFile = "/private/github"
	if e := stockRepositoryConfiguration(a); e == nil {
		t.Fatal("accepted secret file used by other role")
	}
	v.WebhookSecretFile = "/private/webhook"
	v.Pool.Spec.ProviderName = "another"
	if e := stockRepositoryConfiguration(a); e == nil {
		t.Fatal("unknown provider")
	}
	v.Pool.Spec.ProviderName = "capacity"
	a.EnableExperimentalGarmManagement = false
	if e := stockRepositoryConfiguration(a); e == nil {
		t.Fatal("enabled registration without management gate")
	}
}

func TestStockWebhookRoleSeparationRejectsCopiesHardlinksAndRotation(t *testing.T) {
	ctx := context.Background()
	const prefix = "garm-repo-hook-v1:"
	webhook := prefix + strings.Repeat("a", 64)
	root := t.TempDir()
	hookPath, rolePath := filepath.Join(root, "hook"), filepath.Join(root, "role")
	save := func(name, value string) {
		t.Helper()
		if e := os.WriteFile(name, []byte(value+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	save(hookPath, webhook)
	save(rolePath, "different-frozen-token")
	resolve := stockWebhookResolver(hookPath, nil, []string{rolePath})
	if v, e := resolve(ctx); e != nil || v != webhook {
		t.Fatal("safe distinct secret rejected", e)
	}
	save(rolePath, webhook)
	if v, e := resolve(ctx); e == nil || v != "" {
		t.Fatal("copied rotating role was accepted")
	}
	alias := filepath.Join(root, "role-alias")
	if e := os.Link(hookPath, alias); e != nil {
		t.Fatal(e)
	}
	if v, e := stockWebhookResolver(hookPath, nil, []string{alias})(ctx); e == nil || v != "" {
		t.Fatal("hardlinked role was accepted")
	}
	save(rolePath, "rotated-now-different")
	if v, e := stockWebhookResolver(hookPath, [][]byte{[]byte(webhook)}, []string{rolePath})(ctx); e == nil || v != "" {
		t.Fatal("still-active credential accepted after role file rotation")
	}
	save(hookPath, strings.Repeat("b", 64))
	if v, e := resolve(ctx); e == nil || v != "" {
		t.Fatal("bare browser bearer shape was accepted")
	}
	save(hookPath, "ghs_"+strings.Repeat("a", 36))
	if v, e := resolve(ctx); e == nil || v != "" {
		t.Fatal("GitHub installation bearer shape was accepted")
	}
}
