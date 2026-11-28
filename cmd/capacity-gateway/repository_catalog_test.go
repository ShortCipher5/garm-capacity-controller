package main

import "testing"

func TestInstallationCatalogSetupNeverNeedsLiveSecretOrProbe(t *testing.T) {
	a := &adminConfiguration{TokenFile: "/private/reader", ManagementTokenFile: "/private/writer", RepositoryCatalog: &repositoryCatalogConfig{InstallationTokenFile: "/private/not-mounted", AllowedOwnerIDs: []int64{42}}}
	c, e := repoCatalogFor(a)
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	for _, p := range []string{"", "relative", "/private/reader", "/private/writer", "/private/../wrong"} {
		a.RepositoryCatalog.InstallationTokenFile = p
		if c, e := repoCatalogFor(a); e == nil {
			c.Close()
			t.Fatal("accepted", p)
		}
	}
	a.RepositoryCatalog.InstallationTokenFile = "/private/installation"
	a.RepositoryCatalog.AllowedOwnerIDs = []int64{42, 42}
	if c, e := repoCatalogFor(a); e == nil {
		c.Close()
		t.Fatal("accepted duplicate owners")
	}
}
