//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
)

func runRepositoryEnrollment(b []byte) error {
	var p managedgarm.RepositoryEnrollment
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return managedgarm.ErrBoundary
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	rows, e := managedgarm.EnrollReviewedRepositories(ctx, p)
	if e != nil {
		return e
	}
	// Safe sanitized original UUIDs, never tokens or webhook secrets.
	for _, row := range rows {
		fmt.Printf("verified original repository %d %s\n", row.GitHubRepositoryID, row.UUID)
	}
	return nil
}

func runCredentialEnrollment(b []byte) error {
	var p managedgarm.RepositoryEnrollment
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return managedgarm.ErrBoundary
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	receipt, e := managedgarm.EnrollReviewedCredential(ctx, p)
	if e != nil {
		return e
	}
	fmt.Printf("verified original credential %d revision %s\n", receipt.CredentialID, receipt.CredentialUpdatedAt.Format(time.RFC3339Nano))
	return nil
}
