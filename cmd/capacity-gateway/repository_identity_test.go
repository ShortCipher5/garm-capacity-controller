package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

func TestRepositoryIdentityReviewConfigRequiresExistingScope(t *testing.T) {
	c := configuration{}
	if r, err := buildRepositoryIdentityReview(c, nil); r != nil || err != nil {
		t.Fatal("unconfigured reader changed startup", err)
	}
	pin := demandobserver.RepositoryIdentityPin{GitHubID: 7, GarmID: "11111111-1111-4111-8111-111111111111", Slug: "team/repo"}
	c.Admin = &adminConfiguration{RepositoryIdentityReview: &pin}
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("missing existing approved read configuration was accepted")
	}
	c.DemandObserverConfigFile = "already-approved-source"
	if validateRepositoryIdentityReviewConfig(c) != nil {
		t.Fatal("explicit scope rejected")
	}
	c.Admin.GarmManagement = &garmManagementConfiguration{DisabledPoolStageReview: &garmmanagement.DisabledPoolStageScope{RepositoryID: "22222222-2222-4222-8222-222222222222"}}
	if validateRepositoryIdentityReviewConfig(c) == nil {
		t.Fatal("different stage and identity locators can be paired")
	}
	c.Admin.GarmManagement.DisabledPoolStageReview.RepositoryID = pin.GarmID
	if validateRepositoryIdentityReviewConfig(c) != nil {
		t.Fatal("matching configured pins rejected")
	}
}
