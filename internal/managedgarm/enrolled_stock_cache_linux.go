package managedgarm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// Stock v0.2.2 workers/cache/garm_agent.go refreshes and persists a
// util.AgentReleaseIndex even when SyncGARMAgentTools is false. The index is
// advisory upstream metadata, not enrollment authority. The guarded successor
// accepts only a bounded, well-formed cache from the unchanged default source.
const maxEnrolledStockReleaseCacheBytes = 1 << 20

func historicalEnrolledStockInvariant(live initialStockControllerInvariant, index []byte, now time.Time) (initialStockControllerInvariant, error) {
	var zero initialStockControllerInvariant
	// A half-written cache is not a valid stock refresh. Parse both timestamps,
	// and require the fetch to be within the controller's actual lifetime.
	created, createdOK := stockCacheTime(live.CreatedAt)
	fetched, fetchedOK := stockCacheTime(live.CachedReleaseFetchedAt)
	if !createdOK || !fetchedOK || fetched.Before(created) || fetched.After(now) ||
		live.CachedReleaseBytes != int64(len(index)) || live.CachedReleaseSHA256 != hashBytes(index) ||
		!validEnrolledStockReleaseCache(index) {
		return zero, ErrBoundary
	}

	historical := live
	historical.CachedReleaseBytes = 0
	historical.CachedReleaseSHA256 = hashBytes(nil)
	historical.CachedReleaseFetchedAt = ""
	if !historical.freshDefaults() {
		return zero, ErrBoundary
	}
	return historical, nil
}

func stockCacheTime(value string) (time.Time, bool) {
	// GORM/SQLite CAST uses a space and numeric offset; RFC3339Nano is
	// also used by stock serializers. Both are absolute timestamps.
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00"} {
		if t, err := time.Parse(layout, value); err == nil && !t.IsZero() {
			return t, true
		}
	}
	return time.Time{}, false
}

// exactStockCacheObject rejects missing, unknown, duplicate, case-aliased
// and null fields. Plain json.Unmarshal allows several of those silently.
// Only the stock v0.2.2 AgentReleaseIndex wire schema is recognized.
func exactStockCacheObject(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	fields := make(map[string]json.RawMessage, len(keys))
	for dec.More() {
		token, err = dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || fields[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	token, err = dec.Token()
	if err != nil || token != json.Delim('}') || len(fields) != len(keys) {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}

func stockCacheStrings(fields map[string]json.RawMessage, keys ...string) bool {
	for _, key := range keys {
		var value string
		if json.Unmarshal(fields[key], &value) != nil {
			return false
		}
	}
	return true
}

func stockCacheString(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(fields[key], &value) // caller checks the field type
	return value
}

func stockCacheURL(value, host, prefix string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!strings.HasPrefix(u.Path, prefix) || len(u.Path) <= len(prefix) ||
		path.Clean(u.Path) != u.Path || strings.ContainsRune(u.Path, '\\') {
		return false
	}
	// Reject a differently encoded path separator or dot; a downstream
	// URL parser must not reinterpret a path outside this repository.
	escaped := strings.ToLower(u.EscapedPath())
	return !strings.Contains(escaped, "%2f") && !strings.Contains(escaped, "%5c") &&
		!strings.Contains(escaped, "%2e") && !strings.Contains(escaped, "%25")
}

func validEnrolledStockReleaseCache(index []byte) bool {
	if len(index) == 0 || len(index) > maxEnrolledStockReleaseCacheBytes || !utf8.Valid(index) {
		return false
	}
	top, ok := exactStockCacheObject(index, "source_url", "releases")
	if !ok || !stockCacheStrings(top, "source_url") || stockCacheString(top, "source_url") != initialStockDefaultReleasesURL {
		return false
	}
	var releases []json.RawMessage
	if json.Unmarshal(top["releases"], &releases) != nil || len(releases) == 0 || len(releases) > 100 {
		return false
	}
	for _, raw := range releases {
		r, ok := exactStockCacheObject(raw, "tag_name", "name", "tarball_url", "assets", "prerelease", "body")
		if !ok || !stockCacheStrings(r, "tag_name", "name", "tarball_url", "body") ||
			stockCacheString(r, "tag_name") == "" ||
			!stockCacheURL(stockCacheString(r, "tarball_url"), "api.github.com", "/repos/cloudbase/garm-agent/tarball/") {
			return false
		}
		var prerelease bool
		var assets []json.RawMessage
		if json.Unmarshal(r["prerelease"], &prerelease) != nil || json.Unmarshal(r["assets"], &assets) != nil || len(assets) > 256 {
			return false
		}
		for _, raw := range assets {
			if !validEnrolledStockReleaseAsset(raw) {
				return false
			}
		}
	}
	return true
}

func validEnrolledStockReleaseAsset(raw []byte) bool {
	a, ok := exactStockCacheObject(raw, "id", "name", "size", "download_count", "created_at", "digest", "browser_download_url")
	if !ok || !stockCacheStrings(a, "name", "created_at", "digest", "browser_download_url") ||
		stockCacheString(a, "name") == "" ||
		!stockCacheURL(stockCacheString(a, "browser_download_url"), "github.com", "/cloudbase/garm-agent/releases/download/") {
		return false
	}
	for _, key := range []string{"id", "size", "download_count"} {
		var value uint64
		if json.Unmarshal(a[key], &value) != nil || key == "id" && value == 0 {
			return false
		}
	}
	created, err := time.Parse(time.RFC3339Nano, stockCacheString(a, "created_at"))
	if err != nil || created.IsZero() {
		return false
	}
	// GitHub did not always provide asset digests; stock's exact wire type
	// represents that omission as "". Do not use this cache as a trust root.
	d := stockCacheString(a, "digest")
	if d != "" && (!strings.HasPrefix(d, "sha256:") || len(d) != 71 || !digest.MatchString(strings.TrimPrefix(d, "sha256:"))) {
		return false
	}
	return true
}
