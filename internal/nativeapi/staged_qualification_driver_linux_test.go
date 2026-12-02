//go:build linux && garm_disposable_qualification

package nativeapi

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

func TestStagedQualificationDriverChecksPinnedSignatureBeforeRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	approver, approvedKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, untrustedKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newDecision := func() stagedQualificationDriver {
		return stagedQualificationDriver{state: &stagedQualificationState{
			ctx: ctx, planDigest: strings.Repeat("b", 64), approver: [ed25519.PublicKeySize]byte(approver),
		}}
	}
	plan := strings.Repeat("b", 64)
	approvedMessage := stagedQualificationApprovalMessage(plan)
	valid := [ed25519.SignatureSize]byte(ed25519.Sign(approvedKey, approvedMessage))
	wrong := [][ed25519.SignatureSize]byte{
		{},
		[ed25519.SignatureSize]byte(ed25519.Sign(untrustedKey, approvedMessage)),
		[ed25519.SignatureSize]byte(ed25519.Sign(approvedKey, []byte(plan))), // no protocol domain
		[ed25519.SignatureSize]byte(ed25519.Sign(approvedKey, stagedQualificationApprovalMessage(strings.Repeat("c", 64)))),
	}
	for _, signature := range wrong {
		p := newDecision()
		alias := p
		if p.finish(signature) != ErrPolicy || alias.finish(valid) != ErrNative {
			t.Fatal("invalid independent signature or phase retry accepted")
		}
	}
	p := newDecision()
	if p.finish(valid) != ErrNative {
		t.Fatal("valid signature alone supplied genuine staged birth")
	}
	p = newDecision()
	cancel()
	if p.finish(valid) != ErrNative {
		t.Fatal("expired original staged deadline accepted")
	}
}

func TestStagedQualificationDriverNoCandidateFromUnissuedHandles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	approver, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	result, plan, err := prepareStagedQualificationDriver(ctx, &nativecapsule.Staged{}, nativezfs.Birth{}, nativeegress.Birth{},
		PolicySpec{}, nativezfs.CategoryBudgets{}, strings.Repeat("a", 64), [ed25519.PublicKeySize]byte(approver))
	if err != ErrNative || result.state != nil || plan.Digest() != "" {
		t.Fatal("missing actual paused anchored owner was accepted", err)
	}
}
