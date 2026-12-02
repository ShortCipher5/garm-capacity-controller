package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

func TestOriginalRegistrationRecoveryConfigurationFreezesExistingScopeWithoutWriteFlags(t *testing.T) {
	request := "9af2a305-ee23-8426-b0cb-efbb58f1b5c8"
	repo := "22222222-2222-4222-8222-222222222222"
	pin := demandobserver.RepositoryIdentityPin{GarmID: repo, GitHubID: 7, Slug: "team/repo"}
	m := &garmManagementConfiguration{OriginalRegistrationRecoveryRequestID: &request, RepositoryIDs: []string{repo}}
	a := &adminConfiguration{ManagementTokenFile: "protected-write-role", RepositoryIdentityReview: &pin, GarmManagement: m}
	if !validOriginalRegistrationRecoveryConfiguration(a) || a.EnableExperimentalManagement || a.EnableExperimentalGarmManagement {
		t.Fatal("valid narrow role refused or activated broad writes")
	}
	for _, v := range []*bool{&a.EnableExperimentalGarmManagement, &m.ExperimentalConditionalSettings, &m.DiscoveryOnly, &m.ManagedSupervisor} {
		*v = true
		if validOriginalRegistrationRecoveryConfiguration(a) {
			t.Fatal("incompatible source allowed")
		}
		*v = false
	}
	saved := a.ManagementTokenFile
	a.ManagementTokenFile = ""
	if validOriginalRegistrationRecoveryConfiguration(a) {
		t.Fatal("need an independently configured operator credential")
	}
	a.ManagementTokenFile = saved
	other := "33333333-3333-4333-8333-333333333333"
	m.RepositoryPreactivationOriginRequestID = &other
	if validOriginalRegistrationRecoveryConfiguration(a) {
		t.Fatal("staging and recovery scopes split silently")
	}
	m.RepositoryPreactivationOriginRequestID = nil
	pin.GarmID = other
	if validOriginalRegistrationRecoveryConfiguration(a) {
		t.Fatal("unallowlisted repository accepted")
	}
	pin.GarmID = repo
	if _, _, err := newGarmControl(a, "offline-inventory-token", "offline-ledger"); err == nil {
		t.Fatal("no configured exact identity reader accepted")
	}
}
