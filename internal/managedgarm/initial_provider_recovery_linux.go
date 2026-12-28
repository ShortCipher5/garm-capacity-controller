package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"golang.org/x/sys/unix"
)

const providerTransitionV2 = "managed-initial-provider-transition/v2"
const transitionStem = "initial-provider-transition-"

// Keep the original material outside the recovery request. In particular
// never use the first inspection after an interruption as a baseline.
type initialProviderEvidence struct {
	Definitions        [3]string
	Started            [3]string
	StockProofSHA256   string
	ReviewSHA256       string
	ReviewerSPKISHA256 string
}

func (e initialProviderEvidence) valid() bool {
	for i, d := range e.Definitions {
		if t, err := time.Parse(time.RFC3339Nano, e.Started[i]); err != nil || t.IsZero() {
			return false
		}
		if !digest.MatchString(d) {
			return false
		}
	}
	return digest.MatchString(e.ReviewSHA256) && digest.MatchString(e.StockProofSHA256) && digest.MatchString(e.ReviewerSPKISHA256)
}

// The review binds the exact canonical bytes of the intent and all original
// events, in dispatch order. No caller-supplied cursor or operation is executed.
type providerRecoveryReview struct {
	Version             string `json:"version"`
	PrefixSHA256        string `json:"prefix_sha256"`
	Confirmed           int    `json:"confirmed"`
	IssuedAt, ExpiresAt time.Time
}
type providerPrefix struct {
	Journal  initialProviderJournal
	Cursor   int
	Digest   string
	Tracking initialRuntimeTracking
	Returned bool
}

func readProviderPrefix(files *bootstrapFiles, spec Specification) (providerPrefix, error) {
	var out providerPrefix
	invalid := func(label string) (providerPrefix, error) {
		return providerPrefix{}, providerFailure(out.Cursor, "recovery", label)
	}
	h := sha256.New()
	read := func(name string, target any) bool {
		raw, _, err := providerFile(files.root, name, 16384, files.uid, false)
		if err != nil || json.Unmarshal(raw, target) != nil {
			return false
		}
		canonical, err := json.Marshal(target)
		if err != nil || !bytes.Equal(raw, canonical) {
			return false
		}
		h.Write(raw)
		return true
	}
	r := &out.Journal
	if !read(transitionStem+"intent.json", r) || r.Spec != spec || r.Completed != 0 || r.Pending || !validInitialProviderJournal(*r) {
		return invalid("intent")
	}
	if r.Evidence == nil || r.Version != providerTransitionV2 {
		return invalid("original-evidence-missing-new-generation-required")
	}
	if r.Stage == nil || verifyProviderBootstrap(files, *r) != nil {
		return invalid("bootstrap-or-stage")
	}
	out.Tracking.Original = r.Stock
	out.Tracking.OriginalStarted = r.Evidence.Started
	intent := fmt.Sprintf("%x", h.Sum(nil))
	// A dangling link, unreadable file, gap or stray event is never absence.
	dir, err := files.root.Open(".")
	if err != nil {
		return invalid("directory")
	}
	defer dir.Close()
	names, err := dir.Readdirnames(1025)
	if err != nil || len(names) > 1024 {
		return invalid("directory")
	}
	remaining := map[string]bool{}
	for _, name := range names {
		if strings.HasPrefix(name, transitionStem) && name != transitionStem+"intent.json" {
			remaining[name] = true
		}
	}
	for i, op := range r.Operations {
		pending, confirmed := providerEventPath(i, "pending"), providerEventPath(i, "confirmed")
		if !remaining[pending] {
			break
		}
		if !remaining[confirmed] {
			return invalid("pending-without-confirmation")
		}
		expected := initialProviderJournalEvent{Intent: intent, Index: i, Operation: op}
		var a, b initialProviderJournalEvent
		if !read(pending, &a) || a != expected || !read(confirmed, &b) {
			return invalid("event")
		}
		if i >= 4 {
			if out.Tracking.check(i-4, i+1, b.PID, b.Start) != nil {
				return invalid("successor-process")
			}
			expected.PID, expected.Start = b.PID, b.Start
		}
		if b != expected {
			return invalid("confirmation")
		}
		delete(remaining, pending)
		delete(remaining, confirmed)
		out.Cursor++
	}
	if out.Cursor == 0 {
		return invalid("empty-prefix")
	}
	if name := transitionStem + "effects-returned.json"; remaining[name] {
		var value string
		if out.Cursor != len(r.Operations) || !read(name, &value) || value != intent {
			return invalid("effects")
		}
		delete(remaining, name)
		out.Returned = true
	}
	if len(remaining) != 0 {
		return invalid("gap-or-terminal-record")
	}
	out.Digest = fmt.Sprintf("%x", h.Sum(nil))
	return out, nil
}

func verifyProviderRecoveryReview(prefix providerPrefix, raw, sig, pub []byte, now time.Time) (time.Time, error) {
	block, rest := pem.Decode(pub)
	if prefix.Journal.Evidence == nil || block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || hashBytes(block.Bytes) != prefix.Journal.Evidence.ReviewerSPKISHA256 {
		return time.Time{}, ErrBoundary
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	var review providerRecoveryReview
	if err != nil || !ok || !ed25519.Verify(key, raw, sig) || gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil ||
		review.Version != "managed-provider-recovery/v1" || review.PrefixSHA256 != prefix.Digest || review.Confirmed != prefix.Cursor ||
		review.IssuedAt.IsZero() || review.IssuedAt.After(now) || !now.Before(review.ExpiresAt) || review.ExpiresAt.Sub(review.IssuedAt) > 15*time.Minute {
		return time.Time{}, ErrBoundary
	}
	return review.ExpiresAt, nil
}

func lockProviderTransition(files *bootstrapFiles) (*os.File, error) {
	dir, err := files.root.Open(".")
	if err != nil {
		return nil, ErrBoundary
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		dir.Close()
		return nil, ErrBoundary
	}
	return dir, nil
}

// ResumeInitialProviders accepts only a freshly signed exact v2 prefix. A
// pre-v2 site has no durable definition pins and stays held permanently.
func ResumeInitialProviders(ctx context.Context, p InitialProviderTransitionConfig) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validInitialProviderRecipe(p) {
		return ErrBoundary
	}
	files, err := openBootstrapFiles(p.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	lock, err := lockProviderTransition(files)
	if err != nil {
		return providerFailure(0, "recovery", "exclusive-lock")
	}
	defer lock.Close()
	prefix, err := readProviderPrefix(files, p.Boundary)
	if err != nil {
		return err
	}
	urls, _, err := commissionedControllerEvidence(files, p.Boundary)
	evidence := prefix.Journal.Evidence
	if err != nil || urls.ReviewerSPKISHA256 != evidence.ReviewerSPKISHA256 || urls.ReviewSHA256 != evidence.ReviewSHA256 || urls.Review.Generation != providerOriginalGeneration(prefix.Journal) {
		return providerFailure(prefix.Cursor, "recovery", "original-url-proof")
	}
	read := func(name string, max int64) []byte {
		b, _, err := providerFile(files.root, name, max, 0, false)
		if err != nil {
			return nil
		}
		return b
	}
	deadline, err := verifyProviderRecoveryReview(prefix, read("provider-recovery-review.json", 4096), read("provider-recovery-review.sig", 64), read("controller-url-review-public.pem", 4096), time.Now().UTC())
	if err != nil {
		return providerFailure(prefix.Cursor, "recovery", "signed-prefix")
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	daemon, err := openRestartDocker(p.Boundary.DockerSocket)
	if err != nil {
		return providerFailure(prefix.Cursor, "recovery", "daemon")
	}
	defer daemon.transport.CloseIdleConnections()
	return continueProviderTransition(ctx, files, daemon, p, prefix)
}

// Reconstitute the original host-side proof even while stock is stopped.
// The original generation fields are historical inputs to the digest. Live
// process checks use the phase-specific tracker, independently of this proof.
func checkProviderSource(ctx context.Context, r initialProviderJournal, index int) error {
	stock := r.Stock
	boot, err := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || strings.TrimSpace(string(boot)) != stock.BootID {
		return providerFailure(index, "source", "boot")
	}
	parent := filepath.Dir(r.Spec.AdminSecretDirectory)
	base := filepath.Join(parent, "garm-config")
	if index >= 4 {
		base = filepath.Join(parent, initialStageName)
	}
	_, baseDigest, err := initialReadBase(base)
	if err != nil || baseDigest != r.Stage.BaseDigest {
		return providerFailure(index, "source", "original-base")
	}
	config := map[string]initialStockFileIdentity{}
	for _, name := range []string{"api-cert.pem", "api-key.pem", "garm.toml"} {
		_, id, err := initialStockFileInfo(filepath.Join(base, name))
		if err != nil {
			return providerFailure(index, "source", "original-file")
		}
		config[name] = id
	}
	path := filepath.Join(parent, "garm-state", "garm.db")
	info, id, err := initialStockFileInfo(path)
	if err != nil {
		return providerFailure(index, "source", "database-file")
	}
	counts, urls, invariant, err := readInitialFreshStockCounts(ctx, path, stock.ControllerUUID)
	if err != nil {
		return providerFailure(index, "source", "empty-database")
	}
	latest, _, err := initialStockFileInfo(path)
	if err != nil || !os.SameFile(info, latest) {
		return providerFailure(index, "source", "database-identity")
	}
	g := providerOriginalGeneration(r)
	proof := initialFreshStockProof{Version: initialFreshStockProofVersion, Generation: g, ControllerUUID: stock.ControllerUUID, StockDatabase: id, StockConfiguration: config, ProviderEmptyBaseSHA256: baseDigest, Counts: counts, ControllerInvariant: invariant, ControllerURLState: urls}
	d, err := initialFreshProofDigest(proof)
	if err != nil || d != r.Evidence.StockProofSHA256 {
		return providerFailure(index, "source", "original-stock-proof")
	}
	return nil
}

func checkProviderStage(p InitialProviderTransitionConfig, r initialProviderJournal, index int) error {
	if index < 4 {
		current, err := initialReadStage(p, r.Stock.ControllerUUID)
		if err != nil || !reflect.DeepEqual(*r.Stage, current) {
			return providerFailure(index, "source", "stage")
		}
	} else {
		sealed, err := measureStockConfiguration(p.Boundary)
		if err != nil || !reflect.DeepEqual(r.Stage.Sealed, sealed) {
			return providerFailure(index, "source", "installed-seals")
		}
	}
	return nil
}

func providerOriginalGeneration(r initialProviderJournal) initialControllerURLGeneration {
	stock := r.Stock
	return initialControllerURLGeneration{StockID: stock.StockID, ControllerUUID: stock.ControllerUUID, NetworkID: r.Stage.InternalNetworkID, Namespace: stock.Namespace, NamespaceDev: stock.NamespaceDev, NamespaceInode: stock.NamespaceInode, BootID: stock.BootID, PassthroughGeneration: stock.PassthroughGeneration, PIDs: stock.ContainerPIDs, Starts: stock.ContainerStarts}
}
