package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Production does not construct an authority. The eventual installed caller
// must provision these from independently verified custody, never flags or
// contents of the command. Source and identity are pinned by that authority.
type guardedOperatorAuthority struct {
	source, identity, audience string
	key                        ed25519.PublicKey
}

type guardedOperatorReview struct {
	Domain string
	Owner  string
	Policy string
	State  admission.GuardedCreateStopState
}

type guardedOperatorCommand struct {
	Version   string
	Audience  string
	Action    string
	Expires   int64
	Review    guardedOperatorReview
	Signature []byte
}

func (c guardedOperatorCommand) signingBytes() ([]byte, error) {
	c.Signature = nil
	return json.Marshal(c)
}

func guardedOperatorPin(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func guardedCreateOperator(ctx context.Context, args []string, out, diagnostic io.Writer, authority *guardedOperatorAuthority, now func() time.Time) int {
	if len(args) == 0 || (args[0] != "inspect" && args[0] != "inspect-artifact" && args[0] != "stop" && args[0] != "resume") {
		fmt.Fprintln(diagnostic, "invalid guarded-create action")
		return 2
	}
	action := args[0]
	readOnly := action == "inspect" || action == "inspect-artifact"
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("source", "", "existing runtime ledger")
	identity := f.String("identity-file", "", "independently pinned runtime identity file")
	generation := f.Int64("generation", 0, "exact native binding sequence")
	domain := f.String("domain", "", "reviewed native domain fingerprint")
	owner := f.String("owner", "", "reviewed owner client certificate fingerprint")
	policy := f.String("policy", "", "reviewed owner policy fingerprint")
	command := f.String("command-file", "", "signed reviewed local command")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, usage)
		return 0
	} else if err != nil || f.NArg() != 0 || *source == "" || *identity == "" || *generation <= 0 ||
		!guardedOperatorPin(*domain) || !guardedOperatorPin(*owner) || !guardedOperatorPin(*policy) ||
		readOnly != (*command == "") {
		fmt.Fprintln(diagnostic, "invalid guarded-create arguments")
		return 2
	}
	refuse := func() int {
		fmt.Fprintln(diagnostic, "guarded-create not confirmed; qualified signed authority and exact reviewed state are required for changes. Inspect before retrying.")
		return 1
	}
	if !readOnly && (authority == nil || len(authority.key) != ed25519.PublicKeySize ||
		!guardedOperatorPin(authority.audience) || authority.source != *source || authority.identity != *identity) {
		return refuse()
	}
	var cmd guardedOperatorCommand
	if !readOnly {
		raw, err := securefiles.Read(*command, 8192)
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &cmd) != nil {
			return refuse()
		}
		checkedAt := now()
		t := checkedAt.Unix()
		msg, err := cmd.signingBytes()
		if err != nil || cmd.Version != "guarded-create-operator/v1" || cmd.Audience != authority.audience || cmd.Action != action ||
			cmd.Expires <= t || cmd.Expires > t+300 || !ed25519.Verify(authority.key, msg, cmd.Signature) {
			return refuse()
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Unix(cmd.Expires, 0).Sub(checkedAt))
		defer cancel()
	}
	if action == "inspect-artifact" {
		snapshot, err := admission.AssessGuardedCreateArtifact(ctx, *source, *identity, *generation, *domain, *owner, *policy)
		if err != nil || json.NewEncoder(out).Encode(snapshot) != nil {
			fmt.Fprintln(diagnostic, "offline artifact inspection failed; verify lineage and exact binding; no activation is authorized")
			return 1
		}
		return 0
	}
	s, err := admission.OpenRuntimeSQLite(*source, *identity)
	if err != nil {
		return refuse()
	}
	defer s.Close()
	binding, err := s.LookupNativeDomainBinding(ctx, *generation)
	if err != nil || binding.Spec.DomainID != *domain || binding.Spec.OwnerClientLeaf != *owner || binding.Spec.PolicyDigest != *policy {
		return refuse()
	}
	state, err := s.GuardedCreateStopStatus(ctx, binding.Sequence)
	if err != nil {
		return refuse()
	}
	review := guardedOperatorReview{Domain: *domain, Owner: *owner, Policy: *policy, State: state}
	if !readOnly {
		if review != cmd.Review || state.Stopped == (action == "stop") || cmd.Expires <= now().Unix() {
			return refuse()
		}
		review.State, err = s.ChangeGuardedCreateStop(ctx, state, action == "stop")
		if err != nil {
			return refuse()
		}
	}
	if err := json.NewEncoder(out).Encode(review); err != nil {
		return refuse()
	}
	return 0
}
