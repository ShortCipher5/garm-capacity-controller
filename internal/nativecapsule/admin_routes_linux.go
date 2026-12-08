//go:build linux

package nativecapsule

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

// capsuleAdminRequestAllowed limits the routes this in-process transport can
// reach. It is not caller or body authorization, a writer fence, or a policy on
// connections made outside this transport. Keep it aligned with nativeapi's
// concrete client and resource bootstrap requests.
func capsuleAdminRequestAllowed(r *http.Request) bool {
	if r == nil || r.URL == nil || r.RequestURI != "" ||
		(r.Host != "" && r.Host != "native.invalid") {
		return false
	}
	u := r.URL
	if u.Scheme != "http" || u.Host != "native.invalid" || u.User != nil ||
		u.Opaque != "" || u.OmitHost || u.RawPath != "" || u.Fragment != "" || u.RawFragment != "" ||
		u.ForceQuery || u.EscapedPath() != u.Path {
		return false
	}
	for key := range r.Header {
		if strings.EqualFold(key, "Upgrade") || strings.EqualFold(key, "Connection") {
			return false
		}
	}
	segments := strings.Split(u.Path, "/")
	if len(segments) < 2 || segments[0] != "" || segments[1] != "1.0" {
		return false
	}
	path := segments[2:]
	if len(path) == 3 && path[0] == "instances" && capsuleAdminName(path[1]) && path[2] == "files" {
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(query) != 1 || len(query["path"]) != 1 || query.Encode() != u.RawQuery {
			return false
		}
		return capsuleAdminFileAllowed(r.Method, query["path"][0])
	}
	if u.RawQuery != "" {
		return false
	}
	switch len(path) {
	case 0:
		return r.Method == http.MethodGet
	case 1:
		switch path[0] {
		case "images":
			return r.Method == http.MethodPost && r.ContentLength > 0 && r.GetBody == nil && len(r.Header) == 2 &&
				len(r.Header.Values("Content-Type")) == 1 && r.Header.Get("Content-Type") == "application/octet-stream" &&
				len(r.Header.Values("X-Incus-Fingerprint")) == 1 && hash(r.Header.Get("X-Incus-Fingerprint"))
		case "instances", "storage-pools", "networks":
			// Native resource bootstrap requires the latter two collection
			// POSTs. Its own durable consume/complete guard remains in force.
			return r.Method == http.MethodGet || r.Method == http.MethodPost
		}
	case 2:
		switch path[0] {
		case "images":
			return hash(path[1]) && r.Method == http.MethodGet
		case "instances":
			return capsuleAdminName(path[1]) && (r.Method == http.MethodGet || r.Method == http.MethodDelete)
		case "storage-pools", "networks":
			return capsuleAdminName(path[1]) && r.Method == http.MethodGet
		case "operations":
			return capsuleAdminUUID(path[1]) && r.Method == http.MethodGet
		}
	case 3:
		return path[0] == "instances" && capsuleAdminName(path[1]) && path[2] == "state" &&
			(r.Method == http.MethodGet || r.Method == http.MethodPut)
	case 5:
		return r.Method == http.MethodGet && path[0] == "storage-pools" && capsuleAdminName(path[1]) &&
			path[2] == "volumes" && path[3] == "container" && capsuleAdminName(path[4])
	}
	return false
}

func capsuleAdminFileAllowed(method, path string) bool {
	switch path {
	case protectedboot.ManifestPath, protectedboot.JITPath:
		return method == http.MethodHead || method == http.MethodGet || method == http.MethodPost
	case "/etc", "/etc/garm-capacity", "/", "/var", "/var/lib", "/var/lib/garm-capacity":
		return method == http.MethodHead
	}
	const journal = "/var/lib/garm-capacity/"
	if !strings.HasPrefix(path, journal) {
		return false
	}
	rel := strings.TrimPrefix(path, journal)
	if method == http.MethodHead {
		return capsuleAdminUUID(rel)
	}
	id, ok := strings.CutSuffix(rel, "/state.json")
	return method == http.MethodGet && ok && capsuleAdminUUID(id)
}

// Native API's compiled instance, pool and network names use this grammar.
func capsuleAdminName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for i, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' && i > 0) {
			return false
		}
	}
	return true
}

func capsuleAdminUUID(id string) bool {
	if len(id) != 36 || id == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
