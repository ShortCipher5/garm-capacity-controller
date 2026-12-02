package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestDisabledStageReviewConfigurationNeverEnablesWriter(t *testing.T) {
	scope := &garmmanagement.DisabledPoolStageScope{
		RequestID:     "11111111-1111-4111-8111-111111111111",
		RepositoryID:  "22222222-2222-4222-8222-222222222222",
		PoolID:        "33333333-3333-4333-8333-333333333333",
		ForgeEndpoint: "fixture-forge",
	}
	if !validDisabledStageReviewConfiguration(nil) {
		t.Fatal("changed unconfigured behavior")
	}
	a := adminConfiguration{GarmManagement: &garmManagementConfiguration{DisabledPoolStageReview: scope, RepositoryIDs: []string{scope.RepositoryID}}}
	if !validDisabledStageReviewConfiguration(&a) {
		t.Fatal("valid journalled read review refused")
	}
	for _, flag := range []*bool{&a.EnableExperimentalGarmManagement, &a.GarmManagement.ExperimentalConditionalSettings, &a.GarmManagement.ManagedSupervisor, &a.GarmManagement.DiscoveryOnly} {
		*flag = true
		if validDisabledStageReviewConfiguration(&a) {
			t.Fatal("accepted conflicting runtime mode")
		}
		*flag = false
	}
	a.GarmManagement.RepositoryIDs = nil
	if validDisabledStageReviewConfiguration(&a) {
		t.Fatal("unallowlisted repo scope accepted")
	}
}
