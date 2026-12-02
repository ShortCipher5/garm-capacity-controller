package main

import (
	"bytes"
	"encoding/json"
)

// appInstallation captures only authority and account/workload scope, never
// slugs, tokens, credential material or uncontrolled network destinations.
type appInstallation struct {
	App     int64 `json:"app_id"`
	ID      int64 `json:"id"`
	Account struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"account"`
	TargetID    int64             `json:"target_id"`
	TargetType  string            `json:"target_type"`
	Scope       string            `json:"repository_selection"`
	SuspendedAt json.RawMessage   `json:"suspended_at"`
	Permissions map[string]string `json:"permissions"`
	Events      []string          `json:"events"`
}

func (a appInstallation) matches(app int64, s dedicatedScope) bool {
	return a.App == app && a.ID == s.InstallationID && a.Account.ID == s.AccountID && a.TargetID == s.AccountID &&
		(a.TargetType == "User" || a.TargetType == "Organization") && a.Account.Type == a.TargetType &&
		a.Scope == "selected" && bytes.Equal(bytes.TrimSpace(a.SuspendedAt), []byte("null")) &&
		dedicatedGitHubPermissions(a.Permissions) && dedicatedGitHubEvents(a.Events)
}

// Scoped to ordinary repository pools. No org runners, repo webhook
// management, Actions write, contents write or other grants are assumed.
func dedicatedGitHubPermissions(p map[string]string) bool {
	return len(p) == 3 && p["administration"] == "write" && p["actions"] == "read" && p["metadata"] == "read"
}
func dedicatedGitHubEvents(events []string) bool {
	return len(events) == 1 && events[0] == "workflow_job"
}
