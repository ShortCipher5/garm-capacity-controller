package jobobserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

func TestExactCompletionEnrollmentFailsClosed(t *testing.T) {
	repos := []demandrepair.Repository{
		{GarmID: "app", Host: "github.example", Owner: "org", Name: "app"},
		{GarmID: "api", Host: "github.example", Owner: "org", Name: "api"},
	}
	client, err := demandrepair.NewGitHub("https://api.github.example", "github.example", "fixture", func(context.Context, string) (string, error) {
		t.Error("enrollment attempted to read credentials")
		return "", errors.New("not a network test")
	}, &tls.Config{RootCAs: x509.NewCertPool()}, repos)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if source, err := exactSource(client, repos, nil); err != nil || source != nil {
		t.Fatal("legacy config no longer works", err)
	}
	for _, ids := range []map[string]int64{
		{},
		{"app": 10},
		{"app": 10, "api": 10},
		{"app": 10, "wrong": 20},
		{"app": 10, "api": -1},
	} {
		if source, err := exactSource(client, repos, ids); !errors.Is(err, ErrConfiguration) || source != nil {
			t.Fatal("partial or conflicting enrollment was accepted", err)
		}
	}
	ids := map[string]int64{"app": 10, "api": 20}
	source, err := exactSource(client, repos, ids)
	ids["app"] = 30
	if err != nil || source == nil || len(source.Repositories()) != 2 || source.Repositories()[0].GitHubID != 10 {
		t.Fatal("enrollment is not frozen", err)
	}
}
