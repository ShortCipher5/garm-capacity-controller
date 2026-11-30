package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGuardedCreateOperatorExactSignedReview(t *testing.T) {
	enroll, s, _, _, _ := nativeEnrollmentFixture(t)
	ctx := context.Background()
	var out, diagnostic bytes.Buffer
	if run(ctx, append(enroll, "--bind-initial-hosts"), &out, &diagnostic) != 0 {
		t.Fatal(diagnostic.String())
	}
	rows, err := s.NativeDomainEnrollments(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	b := rows[0]
	source, identity := enroll[2], enroll[4]
	base := []string{"--source", source, "--identity-file", identity, "--generation", strconv.FormatInt(b.Sequence, 10),
		"--domain", b.Spec.DomainID, "--owner", b.Spec.OwnerClientLeaf, "--policy", b.Spec.PolicyDigest}
	inspect := func() guardedOperatorReview {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		if run(ctx, append([]string{"guarded-create", "inspect"}, base...), &out, &diagnostic) != 0 {
			t.Fatal(diagnostic.String())
		}
		var review guardedOperatorReview
		if err := json.Unmarshal(out.Bytes(), &review); err != nil {
			t.Fatal(err)
		}
		return review
	}
	initial := inspect()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := &guardedOperatorAuthority{source: source, identity: identity, audience: strings.Repeat("a", 64), key: pub}
	path := filepath.Join(filepath.Dir(source), "guarded-command.json")
	cmd := guardedOperatorCommand{Version: "guarded-create-operator/v1", Audience: trust.audience,
		Action: "stop", Expires: time.Now().Add(time.Minute).Unix(), Review: initial}
	write := func(sign bool) {
		t.Helper()
		if sign {
			msg, err := cmd.signingBytes()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Signature = ed25519.Sign(key, msg)
		}
		raw, err := json.Marshal(cmd)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("write private fixture command", err)
		}
	}
	args := append(append([]string{"stop"}, base...), "--command-file", path)
	write(true)
	if run(ctx, append([]string{"guarded-create"}, args...), &out, &diagnostic) != 1 {
		t.Fatal("unsigned installation accepted a command")
	}
	cmd.Review.Owner = strings.Repeat("f", 64)
	write(false)
	if guardedCreateOperator(ctx, args, &out, &diagnostic, trust, time.Now) != 1 {
		t.Fatal("tampered command accepted")
	}
	cmd.Review = initial
	cmd.Audience = strings.Repeat("b", 64)
	write(true)
	if guardedCreateOperator(ctx, args, &out, &diagnostic, trust, time.Now) != 1 {
		t.Fatal("wrong signed installation audience accepted")
	}
	cmd.Audience = trust.audience
	write(true)
	if guardedCreateOperator(ctx, args, &out, &diagnostic, trust, time.Now) != 0 {
		t.Fatal("qualified stop refused", diagnostic.String())
	}
	stopped := inspect()
	if !stopped.State.Stopped || stopped.State.Revision <= initial.State.Revision || stopped.State.GrantBurned {
		t.Fatal("incorrect committed stop", stopped)
	}
	if guardedCreateOperator(ctx, args, &out, &diagnostic, trust, time.Now) != 1 || inspect() != stopped {
		t.Fatal("replayed command changed committed state")
	}
	cmd.Action, cmd.Review = "resume", stopped
	write(true)
	args[0] = "resume"
	if guardedCreateOperator(ctx, args, &out, &diagnostic, trust, time.Now) != 1 || inspect() != stopped {
		t.Fatal("signed command reopened an unready reconciliation epoch")
	}
}
