package nativeimage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestDirRootIdentityVerifiedBytes(t *testing.T) {
	for _, tc := range []struct {
		name, path, contents string
		ok                   bool
	}{
		{"Debian group master records", "etc/group", "root:*:0:\nnogroup:*:65534:\n", true},
		{"Debian passwd master records", "etc/passwd", "root:*:0:0:root:/root:/bin/bash\nnobody:*:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", true},
		{"Debian files only", "etc/nsswitch.conf", "# Debian local default\npasswd:\tfiles\ngroup: files\nhosts: files dns\n", true},
		{"Debian with systemd fallthrough", "etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd # next if files misses\nhosts: files dns\n", true},
		{"absent root record", "etc/group", "nogroup:*:65534:\n", false},
		{"duplicate root record", "etc/group", "root:*:0:\nroot:*:0:\n", false},
		{"wrong root gid", "etc/group", "root:*:10:\n", false},
		{"wrong uid", "etc/passwd", "root:*:9:0:root:/root:/bin/bash\n", false},
		{"wrong passwd gid", "etc/passwd", "root:*:0:9:root:/root:/bin/bash\n", false},
		{"malformed passwd record", "etc/passwd", "root:*:0:0:\n", false},
		{"NUL in record", "etc/group", "root:*:0:\x00\n", false},
		{"missing NSS group", "etc/nsswitch.conf", "passwd: files\n", false},
		{"duplicate NSS group", "etc/nsswitch.conf", "passwd: files\ngroup: files\ngroup: files\n", false},
		{"misplaced colon cannot hide NSS override", "etc/nsswitch.conf", "passwd: files\ngroup: files\ngroup ldap : files\n", false},
		{"non-ASCII NSS separator", "etc/nsswitch.conf", "passwd: files\ngroup:\u00a0files\n", false},
		{"unterminated NSS record", "etc/nsswitch.conf", "passwd: files\ngroup: files", false},
		{"remote NSS order", "etc/nsswitch.conf", "passwd: files\ngroup: ldap files\n", false},
		{"NSS suppresses success", "etc/nsswitch.conf", "passwd: files\ngroup: files [SUCCESS=continue] systemd\n", false},
		{"oversized input", "etc/group", "root:*:0:\n#" + strings.Repeat("o", dirRootIdentityLimit), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := sha256.Sum256([]byte(tc.contents))
			err := checkDirRootIdentity(tc.path, strings.NewReader(tc.contents), hex.EncodeToString(h[:]))
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrImage) {
				t.Fatalf("expected accepted=%t, got %v", tc.ok, err)
			}
		})
	}
	if err := checkDirRootIdentity("etc/group", strings.NewReader("root:*:0:\n"), strings.Repeat("0", 64)); !errors.Is(err, ErrImage) || !strings.Contains(err.Error(), "reviewed digest") {
		t.Fatalf("expected digest refusal, got %v", err)
	}
}
