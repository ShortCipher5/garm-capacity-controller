//go:build linux

package nativeapi

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

// ObserveGuardedDirPreStart binds authenticated CREATE to the first exact
// root. The caller must commit the resulting identity before issuing START.
func (c *GuardedDirClient) ObserveGuardedDirPreStart(ctx context.Context, p Prepared, create DirNativeResult, parent, claim string,
	paths remotedisktelemetry.GuardedDirPaths) (nativeidentity.DirPreStart, error) {
	var zero nativeidentity.DirPreStart
	if c == nil || !c.exactPrepared(p) || create.phase != "create" || create.operation.Name() != p.Name() ||
		c.daemon.PoolSource != paths.SourceDirectory {
		return zero, ErrNative
	}
	current, err := c.ObserveGuardedDirOperation(ctx, create)
	if err != nil || current.Outcome() != "succeeded" {
		return zero, ErrNative
	}
	read := func() (string, error) {
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name)
		if err != nil {
			return "", err
		}
		return parseStopped(raw, p)
	}
	resource, err := read()
	if err != nil {
		return zero, ErrNative
	}
	a := c.daemon.Allocation
	root, err := remotedisktelemetry.ObserveGuardedDirRoot(ctx, paths, "containers/"+p.name+"/rootfs", a)
	if err != nil {
		return zero, ErrNative
	}
	after, err := read()
	out := nativeidentity.DirPreStart{Allocation: a, ParentClaim: parent, CreateClaim: claim,
		CreateOperation: create.OperationID(), ResourceID: resource, Root: root}
	if err != nil || after != resource || !out.Valid() || c.scope(ctx) != nil {
		return zero, ErrNative
	}
	return out, nil
}

type GuardedDirGuest struct {
	owner    *GuardedDirClient
	original nativeidentity.DirIncarnation
	kernel   nativecapsule.GuestKernel
}

func (g GuardedDirGuest) Close()                                  { g.kernel.Close() }
func (g GuardedDirGuest) Original() nativeidentity.DirIncarnation { return g.original }

func (c *GuardedDirClient) ObserveGuardedDirStart(ctx context.Context, p Prepared, pre nativeidentity.DirPreStart,
	start DirNativeResult, claim string) (GuardedDirGuest, error) {
	var zero GuardedDirGuest
	if c == nil || !c.exactPrepared(p) || !pre.Valid() || pre.Allocation != c.daemon.Allocation ||
		start.phase != "start" || start.operation.Name() != p.Name() {
		return zero, ErrNative
	}
	current, err := c.ObserveGuardedDirOperation(ctx, start)
	if err != nil || current.Outcome() != "succeeded" {
		return zero, ErrNative
	}
	read := func() (string, string, int, error) {
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name)
		if err != nil {
			return "", "", 0, err
		}
		resource, generation, err := parseInstanceFields(raw, p, true)
		if err != nil || resource != pre.ResourceID || !uuid(generation) {
			return "", "", 0, ErrNative
		}
		raw, err = c.transport.read(ctx, "/1.0/instances/"+p.name+"/state")
		if err != nil {
			return "", "", 0, err
		}
		pid, err := parseGuestPID(raw)
		return resource, generation, pid, err
	}
	resource, generation, pid, err := read()
	if err != nil {
		return zero, ErrNative
	}
	held, err := nativecapsule.ObserveGuardedDirGuestPID(ctx, c.daemon.PID, pid, pre.Allocation.DomainID, p.name,
		nativeboundary.Limits{MemoryBytes: p.allocation.RAM * (1 << 20), CPUMilli: p.allocation.CPU, Tasks: 4096}, c.scope)
	if err != nil {
		return zero, ErrNative
	}
	after, nextGen, nextPID, err := read()
	original := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: claim, StartOperation: start.OperationID(),
		RootGeneration: generation, PIDNamespaceInode: held.PIDNamespaceInode(), CgroupInode: held.CgroupInode()}
	if err != nil || resource != after || generation != nextGen || pid != nextPID || !original.Valid() ||
		held.VerifyRunning(ctx, nextPID) != nil {
		held.Close()
		return zero, ErrNative
	}
	return GuardedDirGuest{c, original, held}, nil
}

func (c *GuardedDirClient) CheckGuardedDirRetirement(ctx context.Context, p Prepared, original nativeidentity.DirIncarnation, guest GuardedDirGuest, phase string) error {
	if guest.owner != c || guest.original != original || !original.Valid() {
		return ErrNative
	}
	switch phase {
	case "stop":
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name+"/state")
		if err != nil {
			return err
		}
		pid, err := parseGuestPID(raw)
		if err != nil || guest.kernel.VerifyRunning(ctx, pid) != nil {
			return ErrNative
		}
	case "delete":
		proof, err := guest.kernel.ObservePIDNamespaceTermination(ctx)
		if err != nil || !proof.Terminated() || proof.NamespaceInode() != original.PIDNamespaceInode {
			return ErrNative
		}
	default:
		return ErrNative
	}
	return nil
}

type DirProcessTerminal struct {
	original         nativeidentity.DirIncarnation
	claim, operation string
	at               time.Time
}

// ObserveGuardedDirProcessTerminal needs both the exact positive DELETE and
// the original retained kernel objects. Native absence is never consulted.
func (c *GuardedDirClient) ObserveGuardedDirProcessTerminal(ctx context.Context, guest GuardedDirGuest, deleted DirNativeResult, claim string) (DirProcessTerminal, error) {
	var zero DirProcessTerminal
	i := guest.original
	if c == nil || guest.owner != c || !i.Valid() || !hash(claim) || deleted.phase != "delete" || deleted.incarnation != i.Digest() {
		return zero, ErrNative
	}
	next, err := c.ObserveGuardedDirOperation(ctx, deleted)
	if err != nil || next.Outcome() != "succeeded" {
		return zero, ErrNative
	}
	ns, err := guest.kernel.ObservePIDNamespaceTermination(ctx)
	if err != nil || !ns.Terminated() || ns.NamespaceInode() != i.PIDNamespaceInode {
		return zero, ErrNative
	}
	group, err := guest.kernel.ObserveCgroupRemoval(ctx)
	if err != nil || !group.Removed() || group.CgroupInode() != i.CgroupInode || ctx.Err() != nil {
		return zero, ErrNative
	}
	return DirProcessTerminal{i, claim, deleted.OperationID(), time.Now().UTC()}, nil
}

// Attest renews the challenge-bound signature over the original positive
// terminal fact. A caller cannot construct that fact from a persisted PID.
func (p DirProcessTerminal) Attest(challenge string, signer ed25519.PrivateKey) (nativeidentity.DirProcessRetirementEnvelope, error) {
	now := time.Now().UTC()
	if !p.original.Valid() || !hash(challenge) || len(signer) != ed25519.PrivateKeySize || p.at.IsZero() || now.Before(p.at) {
		return nativeidentity.DirProcessRetirementEnvelope{}, ErrNative
	}
	i := p.original
	terminal, err := json.Marshal([]any{i.Digest(), p.claim, p.operation, p.at})
	if err != nil {
		return nativeidentity.DirProcessRetirementEnvelope{}, ErrNative
	}
	statement := nativeidentity.DirProcessRetirement{Version: nativeidentity.DirProcessRetirementVersion,
		StorageBackend: nativeidentity.DirStorageBackend, OriginalSHA256: i.Digest(), DeleteClaim: p.claim, DeleteOperation: p.operation,
		DeleteOutcome: "succeeded", ResourceID: i.PreStart.ResourceID, CgroupInode: i.CgroupInode, PIDNamespaceInode: i.PIDNamespaceInode,
		CgroupRemoved: true, NamespaceEnded: true, TerminalRecord: nativeidentity.Fingerprint(terminal), Challenge: challenge,
		CompletedAt: p.at, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
	raw, err := json.Marshal(statement)
	if err != nil {
		return nativeidentity.DirProcessRetirementEnvelope{}, ErrNative
	}
	return nativeidentity.DirProcessRetirementEnvelope{Statement: statement,
		Signature: hex.EncodeToString(ed25519.Sign(signer, append([]byte(statement.Version+"\x00"), raw...)))}, nil
}
