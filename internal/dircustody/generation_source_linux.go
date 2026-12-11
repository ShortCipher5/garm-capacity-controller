//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// GenerationSource is independently installed in each consuming service.
// The import accepts only a root-published generation authorized by that
// service's pinned fence and the exact site-enrolled scope.
type GenerationSource struct {
	WriterPublicKey  string               `json:"writer_public_key"`
	HandoffDirectory string               `json:"handoff_directory"`
	Controller       string               `json:"controller"`
	Host             string               `json:"host"`
	GroupID          string               `json:"group_id"`
	RepositoryID     string               `json:"repository_id"`
	Pool             string               `json:"pool"`
	FenceEndpoint    string               `json:"fence_endpoint"`
	FenceServerSPKI  string               `json:"fence_server_spki_sha256"`
	FenceTLS         securefiles.TLSFiles `json:"fence_tls"`
}

func (s GenerationSource) Current(ctx context.Context) (HostGenerationEvidence, error) {
	var zero HostGenerationEvidence
	for _, path := range []string{s.FenceTLS.CA, s.FenceTLS.Certificate, s.FenceTLS.Key} {
		if managedgarm.ValidateSupervisorFilePath(path) != nil {
			return zero, ErrHeld
		}
	}
	trust, err := securefiles.LoadTLS(s.FenceTLS)
	if err != nil {
		return zero, err
	}
	client, err := dirfence.NewClient(s.FenceEndpoint, s.FenceServerSPKI, trust)
	if err != nil {
		return zero, err
	}
	defer client.Close()
	current, err := client.Current(ctx)
	if err != nil {
		return zero, err
	}
	a := current.Allocation
	if !current.Valid() || a.Controller != s.Controller || a.GroupID != s.GroupID || a.RepositoryID != s.RepositoryID || a.Host != s.Host || a.GARMPoolID != s.Pool {
		return zero, ErrHeld
	}
	evidence, err := ReadHostGeneration(s.HandoffDirectory, current.Epoch)
	if err != nil || evidence.Previous != current.PreviousAllocationSHA || evidence.Result.Allocation != a {
		return zero, ErrHeld
	}
	return evidence, nil
}

// Run watches a single independently commissioned scope. It joins the old
// service before a verified successor can occupy its endpoint. A failed
// current-generation start is retried only through the service's original
// journal and exact allocation.
func (s GenerationSource) Run(ctx context.Context, start func(context.Context, HostGenerationEvidence) error) error {
	key, err := hex.DecodeString(s.WriterPublicKey)
	if ctx == nil || start == nil || err != nil || len(key) != ed25519.PublicKeySize {
		return ErrHeld
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var previous HostGenerationEvidence
	var cancel context.CancelFunc
	var done chan error
	stop := func() {
		if cancel != nil {
			cancel()
			<-done
			cancel = nil
			done = nil
		}
	}
	defer stop()
	lastReason := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		e, err := s.Current(ctx)
		if err == nil && previous.Epoch != 0 && e.Result.Allocation != previous.Result.Allocation && (e.Epoch != previous.Epoch+1 || e.Previous != previous.Result.Allocation.Digest()) {
			err = ErrHeld
		}
		if err == nil {
			if _, terminalErr := writeranchor.ReadGenerationTerminal(s.HandoffDirectory, e.Epoch, e.Result.Allocation, ed25519.PublicKey(key)); terminalErr == nil {
				stop()
				previous = e
				select {
				case <-ctx.Done():
					return nil
				case <-tick.C:
				}
				continue
			} else if !errors.Is(terminalErr, os.ErrNotExist) {
				err = terminalErr
			}
		}
		if err == nil {
			if done != nil && e.Result.Allocation != previous.Result.Allocation {
				stop()
			}
			if done == nil {
				inner, c := context.WithCancel(ctx)
				cancel = c
				done = make(chan error, 1)
				previous = e
				go func(result chan<- error) { result <- start(inner, e) }(done)
			}
		} else if reason := err.Error(); reason != lastReason {
			fmt.Fprintf(os.Stderr, "generation import held: %s\n", reason)
			lastReason = reason
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			cancel()
			done = nil
			cancel = nil
			if err != nil && err.Error() != lastReason {
				fmt.Fprintf(os.Stderr, "generation %d held: %v\n", previous.Epoch, err)
				lastReason = err.Error()
			}
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		case <-tick.C:
		}
	}
}

// GenerationDirectory creates only the original operation's private directory
// inside the role's precommissioned state root.
func GenerationDirectory(root, id string) (string, error) {
	if !validHash(id) || managedgarm.ValidateSupervisorFilePath(filepath.Join(root, "guard")) != nil {
		return "", ErrHeld
	}
	parent, err := lockDirectory(root)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	dir, err := birthStateDirectory(parent, id)
	if err != nil {
		return "", err
	}
	dir.Close()
	return filepath.Join(root, id), nil
}

// ensureRoleEnrollment permits idempotent startup of a previously provisioned
// original. A missing enrollment may only be created in a pristine directory.
func ensureRoleEnrollment(root, id string, record any) (string, error) {
	path, err := GenerationDirectory(root, id)
	if err != nil {
		return "", err
	}
	dir, err := lockDirectory(path)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	raw, err := readRecord(dir, "enrollment.json")
	want := canonical(record)
	if err == nil && bytes.Equal(raw, want) {
		return path, nil
	}
	if !errors.Is(err, errRecordAbsent) {
		return "", ErrHeld
	}
	names, err := dir.Readdirnames(-1)
	if err != nil || len(names) != 0 {
		return "", ErrHeld
	}
	if err := writeRecord(dir, "enrollment.json", want); err != nil {
		return "", err
	}
	return path, nil
}
func EnsureFencedCustodyEnrollment(root string, e Enrollment) (string, error) {
	if !e.Allocation.Valid() || !e.Allocation.Staged() || !validHash(e.PolicySHA256) || !validHash(e.InitialHead.CheckpointSHA256) || e.InitialHead.Epoch == 0 || !e.validRootRelative() {
		return "", ErrHeld
	}
	return ensureRoleEnrollment(root, e.Allocation.ID, e)
}
func EnsureFencedExclusionEnrollment(root string, e ExclusionEnrollment) (string, error) {
	if !e.Valid() {
		return "", ErrHeld
	}
	return ensureRoleEnrollment(root, e.Allocation.ID, e)
}

// RetirementHead retains the commissioned keeper genesis for epoch one and
// verifies the exact predecessor before deriving a successor's original head.
func (s GenerationSource) RetirementHead(e HostGenerationEvidence, binding writeranchor.Binding, role string, initial writeranchor.Head) (writeranchor.Head, error) {
	if e.Epoch == 1 {
		return initial, nil
	}
	previous, err := ReadHostGeneration(s.HandoffDirectory, e.Epoch-1)
	if err != nil || previous.Result.Allocation.Digest() != e.Previous {
		return writeranchor.Head{}, ErrHeld
	}
	return writeranchor.GenerationRetirementHead(binding, role, previous.Result.Allocation, e.Result.Allocation, e.Epoch)
}
