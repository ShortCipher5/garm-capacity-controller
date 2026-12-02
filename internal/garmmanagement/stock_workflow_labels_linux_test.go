package garmmanagement

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestStockPoolLabelCheckPreservesEnrollmentRevision(t *testing.T) {
	client, err := garmapi.NewManagement(garmapi.ManagementConfig{
		Endpoint: "https://garm.example", Token: "fixture-token", AllowWrites: true, AllowStockDisabledPoolCreation: true, AllowStockRepositoryEnrollment: true,
		Trust: &tls.Config{RootCAs: x509.NewCertPool()}, Providers: []string{"capacity"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	w1 := &StockRepositoryWriter{ManagementClient: client, budgetRevision: "previous"}
	w2 := &StockRepositoryWriter{ManagementClient: client, budgetRevision: "previous"}
	spec := nativeStageSpec()
	spec.TemplateID = 43
	spec.Tags = []string{"linux", "self-hosted"}
	recipe := StockRepositoryPoolRecipe{Spec: spec, GroupID: "22222222-2222-4222-8222-222222222222"}
	if err := w1.SetPoolRecipe(recipe); err != nil {
		t.Fatal(err)
	}
	recipe.WorkflowLabels = []string{"self-hosted", "linux"}
	if err := w2.SetPoolRecipe(recipe); err != nil {
		t.Fatal(err)
	}
	if w1.budgetRevision != w2.budgetRevision {
		t.Fatal("guard-only configuration changed durable identity")
	}
	recipe.WorkflowLabels[0] = "mutated"
	if w2.pool.WorkflowLabels[1] != "self-hosted" {
		t.Fatal("canonical recipe retains mutable caller storage")
	}
}
