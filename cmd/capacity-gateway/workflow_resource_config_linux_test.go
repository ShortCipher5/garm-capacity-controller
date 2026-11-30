package main

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/workflowevidence"
)

func TestInstalledWorkflowOwnerConfig(t *testing.T) {
	f := newCIHistoryFixture(t)
	config := testReviewShape()
	config.CIHealth, config.DemandObserverConfigFile = reviewedWorkflowSourceFixture(t, f, t.TempDir())
	config.EnableCIWorkflowResources = true
	w := config.CIHealth.History.Workflows[0]
	p := workflowevidence.Config{RepositoryID: w.RepositoryID, WorkflowID: w.WorkflowID, Metadata: workflowevidence.Pin{Socket: "/private/metadata", PublicKey: strings.Repeat("a", 64), PeerUID: 59001}, Capture: workflowevidence.Pin{Socket: "/private/capture", PublicKey: strings.Repeat("b", 64), PeerUID: 59002}}
	config.CIHealth.WorkflowEvidence = &p
	if e := validateCIHealthConfiguration(config); e != nil {
		t.Fatal(e)
	}
	src, e := configureWorkflowOwner(t.Context(), config, nil)
	if src == nil || e != nil {
		t.Fatal("installed startup did not instantiate bounded reader", e)
	}
	if _, e := configureWorkflowOwner(t.Context(), config, src); e == nil {
		t.Fatal("two sources authorized")
	}
	p.WorkflowID++
	if validateCIHealthConfiguration(config) == nil {
		t.Fatal("unreviewed workflow accepted")
	}
	p.WorkflowID--
	config.EnableCIWorkflowResources = false
	if validateCIHealthConfiguration(config) == nil {
		t.Fatal("configured reader bypassed opt-in")
	}
}
