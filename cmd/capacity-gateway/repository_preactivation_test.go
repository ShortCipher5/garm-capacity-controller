package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestRepositoryPreactivationConfigurationPinsExistingReadScopes(t *testing.T) {
	origin := "9af2a305-ee23-8426-b0cb-efbb58f1b5c8"
	stage := garmmanagement.DisabledPoolStageScope{RequestID: "11111111-1111-4111-8111-111111111111", RepositoryID: "22222222-2222-4222-8222-222222222222", PoolID: "33333333-3333-4333-8333-333333333333", ForgeEndpoint: "fixture-forge"}
	pin := demandobserver.RepositoryIdentityPin{GitHubID: 7, GarmID: stage.RepositoryID, Slug: "fixture/repository"}
	a := &adminConfiguration{RepositoryIdentityReview: &pin, GarmManagement: &garmManagementConfiguration{
		RepositoryIDs: []string{stage.RepositoryID}, DisabledPoolStageReview: &stage, RepositoryPreactivationOriginRequestID: &origin,
	}}
	c := configuration{Admin: a, DemandObserverConfigFile: "offline-fixture"}
	if validateRepositoryIdentityReviewConfig(c) != nil {
		t.Fatal("valid fixed review refused")
	}
	if _, _, err := newGarmControl(a, "inventory-only", "offline-ledger"); err == nil {
		t.Fatal("runtime allowed missing authenticated reader")
	}
	for _, flag := range []*bool{&a.EnableExperimentalGarmManagement, &a.GarmManagement.DiscoveryOnly, &a.GarmManagement.ManagedSupervisor, &a.GarmManagement.ExperimentalConditionalSettings} {
		*flag = true
		if validateRepositoryIdentityReviewConfig(c) == nil {
			t.Fatal("incompatible mode accepted")
		}
		*flag = false
	}
	pin.GarmID = stage.PoolID
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("different locator accepted")
	}
	pin.GarmID = stage.RepositoryID
	a.RepositoryIdentityReview = nil
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("missing pinned reader accepted")
	}
	a.RepositoryIdentityReview = &pin
	origin = stage.RequestID
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("stage reused as the registration receipt")
	}
	origin = ""
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("explicit empty origin accepted")
	}
	a.GarmManagement.RepositoryPreactivationOriginRequestID = nil
	if validateRepositoryIdentityReviewConfig(c) != nil {
		t.Fatal("existing default-off settings became invalid")
	}
}
