package managedgarm

import (
	"strings"
	"testing"
	"time"
)

const testEnrolledStockCache = `{"source_url":"https://api.github.com/repos/cloudbase/garm-agent/releases","releases":[{"tag_name":"v0.1.0","name":"Release","tarball_url":"https://api.github.com/repos/cloudbase/garm-agent/tarball/v0.1.0","assets":[{"id":1,"name":"garm-agent-linux-amd64","size":123,"download_count":0,"created_at":"2020-01-01T00:00:00Z","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","browser_download_url":"https://github.com/cloudbase/garm-agent/releases/download/v0.1.0/garm-agent-linux-amd64"}],"prerelease":false,"body":"Release notes"}]}`

func TestEnrolledStockCacheStrictWireValidation(t *testing.T) {
	if !validEnrolledStockReleaseCache([]byte(testEnrolledStockCache)) {
		t.Fatal("valid stock release index rejected")
	}
	for name, mutation := range map[string]string{
		"duplicate":                strings.Replace(testEnrolledStockCache, `"source_url":`, `"source_url":"bad","source_url":`, 1),
		"case alias":               strings.Replace(testEnrolledStockCache, `"source_url":`, `"Source_URL":`, 1),
		"foreign source":           strings.Replace(testEnrolledStockCache, initialStockDefaultReleasesURL, "https://example.com/releases", 1),
		"foreign asset":            strings.Replace(testEnrolledStockCache, "https://github.com/cloudbase/garm-agent/releases/download/", "https://example.com/", 1),
		"path escape":              strings.Replace(testEnrolledStockCache, "/cloudbase/garm-agent/releases/download/", "/cloudbase/garm-agent/releases/download/../../../other/", 1),
		"encoded dot":              strings.Replace(testEnrolledStockCache, "/cloudbase/garm-agent/releases/download/", "/cloudbase/garm-agent/releases/download/%2e%2e/", 1),
		"encoded slash":            strings.Replace(testEnrolledStockCache, "/releases/download/v0.1.0/", "/releases/download/v0.1.0%2f", 1),
		"double encoded separator": strings.Replace(testEnrolledStockCache, "/releases/download/v0.1.0/", "/releases/download/v0.1.0%252f", 1),
		"foreign tarball":          strings.Replace(testEnrolledStockCache, "https://api.github.com/repos/cloudbase/garm-agent/tarball/", "https://api.github.com/repos/other/repo/tarball/", 1),
		"invalid digest":           strings.Replace(testEnrolledStockCache, "sha256:"+strings.Repeat("1", 64), "sha256:bad", 1),
		"unknown asset":            strings.Replace(testEnrolledStockCache, `"id":1`, `"id":1,"extra":1`, 1),
		"missing asset":            strings.Replace(testEnrolledStockCache, `"id":1,`, "", 1),
		"duplicate asset":          strings.Replace(testEnrolledStockCache, `"id":1`, `"id":2,"id":1`, 1),
		"negative size":            strings.Replace(testEnrolledStockCache, `"size":123`, `"size":-1`, 1),
		"fractional id":            strings.Replace(testEnrolledStockCache, `"id":1`, `"id":1.5`, 1),
		"null":                     strings.Replace(testEnrolledStockCache, `"name":"Release"`, `"name":null`, 1),
		"invalid date":             strings.Replace(testEnrolledStockCache, "2020-01-01T00:00:00Z", "invalid", 1),
		"empty tag":                strings.Replace(testEnrolledStockCache, `"tag_name":"v0.1.0"`, `"tag_name":""`, 1),
		"invalid bool":             strings.Replace(testEnrolledStockCache, `"prerelease":false`, `"prerelease":"false"`, 1),
		"trailing data":            testEnrolledStockCache + "{}",
		"malformed":                testEnrolledStockCache[:len(testEnrolledStockCache)-1],
		"oversized":                strings.Repeat(" ", maxEnrolledStockReleaseCacheBytes) + testEnrolledStockCache,
		"invalid utf8":             strings.Replace(testEnrolledStockCache, "Release notes", "\xff", 1),
		"empty release":            `{"source_url":"https://api.github.com/repos/cloudbase/garm-agent/releases","releases":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if validEnrolledStockReleaseCache([]byte(mutation)) {
				t.Fatal("invalid stock cache accepted")
			}
		})
	}
	// Upstream assets predating GitHub digest publication are legitimate.
	legacy := strings.Replace(testEnrolledStockCache, "sha256:"+strings.Repeat("1", 64), "", 1)
	if !validEnrolledStockReleaseCache([]byte(legacy)) {
		t.Fatal("valid older release asset rejected")
	}
}

func TestEnrolledStockCacheHistoricalNormalization(t *testing.T) {
	initial := initialStockControllerInvariant{
		RowID: "11111111-1111-4111-8111-111111111111", CreatedAt: "2026-12-27 08:00:00.123456789+00:00",
		GARMAgentReleasesURL: initialStockDefaultReleasesURL, MinimumJobAgeBackoff: 30,
		CachedReleaseSHA256: hashBytes(nil),
	}
	live := initial
	live.CachedReleaseBytes = int64(len(testEnrolledStockCache))
	live.CachedReleaseSHA256 = hashBytes([]byte(testEnrolledStockCache))
	live.CachedReleaseFetchedAt = "2026-12-29 06:07:20.066380925+00:00"
	now, _ := time.Parse(time.RFC3339, "2026-12-29T13:00:00Z")
	if live.freshDefaults() {
		t.Fatal("fresh gate accepted populated cache")
	}
	normal, err := historicalEnrolledStockInvariant(live, []byte(testEnrolledStockCache), now)
	if err != nil || normal != initial || !normal.freshDefaults() {
		t.Fatal("historical initial invariant not preserved", err)
	}
	for name, change := range map[string]func(*initialStockControllerInvariant){
		"missing timestamp":  func(v *initialStockControllerInvariant) { v.CachedReleaseFetchedAt = "" },
		"future timestamp":   func(v *initialStockControllerInvariant) { v.CachedReleaseFetchedAt = "2026-12-30T00:00:00Z" },
		"prebirth timestamp": func(v *initialStockControllerInvariant) { v.CachedReleaseFetchedAt = "2026-12-26T00:00:00Z" },
		"checksum":           func(v *initialStockControllerInvariant) { v.CachedReleaseSHA256 = hashBytes(nil) },
		"size":               func(v *initialStockControllerInvariant) { v.CachedReleaseBytes-- },
		"agent version":      func(v *initialStockControllerInvariant) { v.GARMAgentVersion = "latest" },
		"releases URL":       func(v *initialStockControllerInvariant) { v.GARMAgentReleasesURL = "https://example.com/releases" },
		"deleted row":        func(v *initialStockControllerInvariant) { v.DeletedAt = "2026-12-28T00:00:00Z" },
		"row id":             func(v *initialStockControllerInvariant) { v.RowID = "invalid" },
		"backoff":            func(v *initialStockControllerInvariant) { v.MinimumJobAgeBackoff++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := live
			change(&changed)
			if _, err := historicalEnrolledStockInvariant(changed, []byte(testEnrolledStockCache), now); err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
}
