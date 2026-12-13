package nativeimage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const dirRootIdentityLimit = 64 << 10

var dirRootIdentityPaths = [...]string{"etc/group", "etc/passwd", "etc/nsswitch.conf"}

type dirRootIdentityError struct{ path, reason string }

func (e *dirRootIdentityError) Error() string {
	return fmt.Sprintf("%v: DIR runtime /%s %s", ErrImage, e.path, e.reason)
}

func (e *dirRootIdentityError) Unwrap() error { return ErrImage }

func isDirRootIdentityPath(p string) bool {
	for _, name := range dirRootIdentityPaths {
		if p == name {
			return true
		}
	}
	return false
}

// Check the same bounded bytes for both the inventory digest and identity.
// Diagnostics contain only fixed names/reasons, never account file contents.
func checkDirRootIdentity(name string, r io.Reader, wantSHA string) error {
	raw, err := io.ReadAll(io.LimitReader(r, dirRootIdentityLimit+1))
	if err != nil || len(raw) == 0 || len(raw) > dirRootIdentityLimit || raw[len(raw)-1] != '\n' ||
		strings.ContainsAny(string(raw), "\x00\r") {
		return &dirRootIdentityError{path: name, reason: "must be bounded newline-terminated text"}
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != wantSHA {
		return &dirRootIdentityError{path: name, reason: "does not match its reviewed digest"}
	}
	switch name {
	case "etc/group":
		if validDirRootAccount(string(raw), false) {
			return nil
		}
		return &dirRootIdentityError{path: name, reason: "must define one well-formed root group with GID 0"}
	case "etc/passwd":
		if validDirRootAccount(string(raw), true) {
			return nil
		}
		return &dirRootIdentityError{path: name, reason: "must define one well-formed root user with UID and GID 0"}
	case "etc/nsswitch.conf":
		if validDirRootNSS(string(raw)) {
			return nil
		}
		return &dirRootIdentityError{path: name, reason: "must define passwd and group as files or files systemd, without action overrides"}
	}
	return ErrImage
}

func validDirRootAccount(text string, passwd bool) bool {
	fieldCount := 4
	if passwd {
		fieldCount = 7
	}
	rootSeen := false
	for line := range strings.SplitSeq(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != fieldCount || fields[0] == "" ||
			strings.ContainsAny(fields[0], " \t\v\f") || strings.HasPrefix(fields[0], "+") ||
			strings.HasPrefix(fields[0], "-") {
			return false
		}
		if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
			return false
		}
		if passwd {
			if _, err := strconv.ParseUint(fields[3], 10, 32); err != nil {
				return false
			}
		}
		if fields[0] == "root" {
			if rootSeen || fields[2] != "0" || passwd && fields[3] != "0" {
				return false
			}
			rootSeen = true
		}
	}
	return rootSeen
}

func validDirRootNSS(text string) bool {
	seen := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if strings.TrimSpace(line) == "" {
			continue
		}
		database, value, ok := strings.Cut(line, ":")
		if !ok {
			return false
		}
		database = strings.Trim(database, " \t\v\f")
		for _, c := range database {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-') {
				return false
			}
		}
		if database == "" {
			return false
		}
		if !strings.EqualFold(database, "passwd") && !strings.EqualFold(database, "group") {
			continue
		}
		if (database != "passwd" && database != "group") || seen[database] {
			return false
		}
		sources := strings.FieldsFunc(value, func(c rune) bool {
			return c == ' ' || c == '\t' || c == '\v' || c == '\f'
		})
		if len(sources) == 0 || sources[0] != "files" || len(sources) > 2 ||
			len(sources) == 2 && sources[1] != "systemd" {
			return false
		}
		seen[database] = true
	}
	return seen["passwd"] && seen["group"]
}
