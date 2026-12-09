//go:build linux

package dirintake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const (
	ContinuityProofVersion = "garm-dir-egress-continuity/v1"
	maxContinuityLifetime  = 10 * time.Second
)

var (
	// ErrContinuityBroken indicates that continuous host-side no-direct-path
	// network enforcement could not be proven across the runner's full lifetime
	// (e.g., firewall loss/recreation, verification gap, stale proof, reboot, or
	// broker restart while active). A later healthy snapshot never repairs it.
	ErrContinuityBroken = errors.New("continuous mediated egress enforcement broken or unproven")
)

// ContinuityBinding pins a continuity witness to one exact original runner,
// allocation, owner generation, and nftables no-direct-path policy.
type ContinuityBinding struct {
	AllocationSHA256 string `json:"allocation_sha256"`
	RunnerID         int64  `json:"runner_id"`
	RunnerName       string `json:"runner_name"`
	OwnerIncarnation string `json:"owner_incarnation"`
	PolicyDigest     string `json:"policy_digest"`
	TableName        string `json:"table_name"`
	BootID           string `json:"boot_id"`
}

func (b ContinuityBinding) Valid() bool {
	return validHex32(b.AllocationSHA256) && b.RunnerID > 0 && b.RunnerName != "" &&
		validHex32(b.OwnerIncarnation) && validHex32(b.PolicyDigest) &&
		isSafeNFTIdent(b.TableName) && b.BootID != ""
}

// ContinuityStatement is the canonical signed attestation proving continuous,
// uninterrupted kernel nftables no-direct-path enforcement with unchanged
// table/rule handles across [StartedAt, ContinuousThrough].
type ContinuityStatement struct {
	Version           string    `json:"version"`
	LeaseID           string    `json:"lease_id"`
	AllocationSHA256  string    `json:"allocation_sha256"`
	RunnerID          int64     `json:"runner_id"`
	RunnerName        string    `json:"runner_name"`
	OwnerIncarnation  string    `json:"owner_incarnation"`
	PolicyDigest      string    `json:"policy_digest"`
	TableName         string    `json:"table_name"`
	BootID            string    `json:"boot_id"`
	TableHandle       int64     `json:"table_handle"`
	RuleHandles       []int64   `json:"rule_handles"`
	StartedAt         time.Time `json:"started_at"`
	ContinuousThrough time.Time `json:"continuous_through"`
	LastVerifiedAt    time.Time `json:"last_verified_at"`
	CheckCount        uint64    `json:"check_count"`
	MaxGapMillis      int64     `json:"max_gap_millis"`
	Challenge         string    `json:"challenge"`
	ObservedAt        time.Time `json:"observed_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

type ContinuityEnvelope struct {
	Statement    ContinuityStatement `json:"statement"`
	SignatureHex string              `json:"signature_hex"`
}

func canonicalContinuityBytes(stmt ContinuityStatement) ([]byte, error) {
	raw, err := json.Marshal(stmt)
	if err != nil {
		return nil, err
	}
	return append([]byte("garm-dir-egress-continuity-sign/v1\x00"), raw...), nil
}

func SignContinuityStatement(stmt ContinuityStatement, signer ed25519.PrivateKey) (ContinuityEnvelope, error) {
	if len(signer) != ed25519.PrivateKeySize || stmt.Version != ContinuityProofVersion {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	msg, err := canonicalContinuityBytes(stmt)
	if err != nil {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	sig := ed25519.Sign(signer, msg)
	return ContinuityEnvelope{
		Statement:    stmt,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// VerifyContinuityEnvelope verifies an independent continuity proof envelope,
// requiring exact binding, valid Ed25519 signature, fresh challenge, non-zero
// kernel table/rule handles, and unbroken coverage across [mustCoverFrom, mustCoverThrough].
func VerifyContinuityEnvelope(env ContinuityEnvelope, pub ed25519.PublicKey, binding ContinuityBinding,
	challenge string, mustCoverFrom, mustCoverThrough, now time.Time) (string, error) {
	if len(pub) != ed25519.PublicKeySize || !binding.Valid() || !validHex32(challenge) {
		return "", ErrContinuityBroken
	}
	stmt := env.Statement
	if stmt.Version != ContinuityProofVersion || !validHex32(stmt.LeaseID) ||
		stmt.AllocationSHA256 != binding.AllocationSHA256 ||
		stmt.RunnerID != binding.RunnerID ||
		stmt.RunnerName != binding.RunnerName ||
		stmt.OwnerIncarnation != binding.OwnerIncarnation ||
		stmt.PolicyDigest != binding.PolicyDigest ||
		stmt.TableName != binding.TableName ||
		stmt.BootID != binding.BootID ||
		stmt.Challenge != challenge ||
		stmt.TableHandle <= 0 || len(stmt.RuleHandles) == 0 ||
		stmt.CheckCount == 0 || stmt.MaxGapMillis <= 0 {
		return "", ErrContinuityBroken
	}
	for _, h := range stmt.RuleHandles {
		if h <= 0 {
			return "", ErrContinuityBroken
		}
	}
	if stmt.StartedAt.IsZero() || stmt.ContinuousThrough.IsZero() || stmt.LastVerifiedAt.IsZero() ||
		stmt.ObservedAt.IsZero() || stmt.ExpiresAt.IsZero() {
		return "", ErrContinuityBroken
	}
	if stmt.ContinuousThrough.Before(stmt.StartedAt) || stmt.LastVerifiedAt.Before(stmt.ContinuousThrough) {
		return "", ErrContinuityBroken
	}
	if !mustCoverFrom.IsZero() && stmt.StartedAt.After(mustCoverFrom) {
		return "", ErrContinuityBroken
	}
	if !mustCoverThrough.IsZero() && stmt.ContinuousThrough.Before(mustCoverThrough) {
		return "", ErrContinuityBroken
	}
	life := stmt.ExpiresAt.Sub(stmt.ObservedAt)
	if life <= 0 || life > maxContinuityLifetime || now.After(stmt.ExpiresAt) {
		return "", ErrContinuityBroken
	}
	if now.Sub(stmt.LastVerifiedAt) > time.Duration(stmt.MaxGapMillis)*time.Millisecond {
		return "", ErrContinuityBroken
	}
	sig, err := hex.DecodeString(env.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != env.SignatureHex {
		return "", ErrContinuityBroken
	}
	msg, err := canonicalContinuityBytes(stmt)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return "", ErrContinuityBroken
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", ErrContinuityBroken
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ContinuityProvider supplies a fresh signed ContinuityEnvelope for a given
// challenge covering through mustCoverThrough.
type ContinuityProvider func(ctx context.Context, challenge string, mustCoverThrough time.Time) (ContinuityEnvelope, error)

// EgressContinuityWitness is an independent lifetime monitor that verifies the
// kernel nftables no-direct-path table and its exact table/rule handles across
// the entire runner lifetime. Once ANY gap, rule modification, handle change
// (flush+recreate), or reboot occurs, GapDetected is PERMANENTLY latched and
// cannot be cleared by a later healthy snapshot.
type EgressContinuityWitness struct {
	binding ContinuityBinding
	spec    MediatedEgressSpec
	reader  NFTTableReader
	bootID  func() (string, error)
	signer  ed25519.PrivateKey
	maxGap  time.Duration
	sigWin  time.Duration
	now     func() time.Time
	leaseID string

	mu           sync.Mutex
	started      bool
	startedAt    time.Time
	lastVerified time.Time
	checkCount   uint64
	tableHandle  int64
	ruleHandles  []int64
	gapDetected  bool
	gapReason    string
}

type ContinuityWitnessConfig struct {
	Allocation nativeidentity.DirAllocation
	RunnerID   int64
	RunnerName string
	Spec       MediatedEgressSpec
	Reader     NFTTableReader
	BootID     func() (string, error)
	Signer     ed25519.PrivateKey
	MaxGap     time.Duration
	SigWindow  time.Duration
	Now        func() time.Time
}

func NewEgressContinuityWitness(cfg ContinuityWitnessConfig) (*EgressContinuityWitness, error) {
	if !cfg.Allocation.Valid() || !cfg.Allocation.Staged() ||
		!cfg.Spec.Valid() || len(cfg.Signer) != ed25519.PrivateKeySize {
		return nil, ErrContinuityBroken
	}
	if (cfg.RunnerID == 0) != (cfg.RunnerName == "") || cfg.RunnerID < 0 || len(cfg.RunnerName) > 128 {
		return nil, ErrContinuityBroken
	}
	maxGap := cfg.MaxGap
	if maxGap <= 0 {
		maxGap = 2 * time.Second
	}
	sigWin := cfg.SigWindow
	if sigWin <= 0 || sigWin > maxContinuityLifetime {
		sigWin = 5 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	bootFn := cfg.BootID
	if bootFn == nil {
		fixed := cfg.Allocation.BootID
		bootFn = func() (string, error) { return fixed, nil }
	}
	binding := ContinuityBinding{
		AllocationSHA256: cfg.Allocation.Digest(),
		RunnerID:         cfg.RunnerID,
		RunnerName:       cfg.RunnerName,
		OwnerIncarnation: cfg.Allocation.OwnerIncarnation,
		PolicyDigest:     cfg.Allocation.PolicyDigest,
		TableName:        cfg.Spec.TableName,
		BootID:           cfg.Allocation.BootID,
	}
	if !validHex32(binding.AllocationSHA256) || !validHex32(binding.OwnerIncarnation) ||
		!validHex32(binding.PolicyDigest) || !isSafeNFTIdent(binding.TableName) || binding.BootID == "" {
		return nil, ErrContinuityBroken
	}
	if binding.RunnerID > 0 && !binding.Valid() {
		return nil, ErrContinuityBroken
	}
	leaseSeed, err := randomChallenge()
	if err != nil {
		return nil, err
	}
	return &EgressContinuityWitness{
		binding: binding,
		spec:    cfg.Spec,
		reader:  cfg.Reader,
		bootID:  bootFn,
		signer:  append(ed25519.PrivateKey(nil), cfg.Signer...),
		maxGap:  maxGap,
		sigWin:  sigWin,
		now:     nowFn,
		leaseID: leaseSeed,
	}, nil
}

// BindRunner immutably binds a pre-commission witness to the exact numeric
// GitHub runner ID and name once commissioned before START. Rebinding to a
// different runner permanently latches GapDetected.
func (w *EgressContinuityWitness) BindRunner(runnerID int64, runnerName string) error {
	if runnerID <= 0 || runnerName == "" || len(runnerName) > 128 {
		return ErrContinuityBroken
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.gapDetected {
		return ErrContinuityBroken
	}
	if w.binding.RunnerID != 0 || w.binding.RunnerName != "" {
		if w.binding.RunnerID == runnerID && w.binding.RunnerName == runnerName {
			return nil
		}
		w.gapDetected = true
		w.gapReason = "runner_binding_conflict"
		return ErrContinuityBroken
	}
	w.binding.RunnerID = runnerID
	w.binding.RunnerName = runnerName
	return nil
}

// Run continuously checks kernel nftables handles on interval until ctx is done.
func (w *EgressContinuityWitness) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = w.maxGap / 3
		if interval < 100*time.Millisecond {
			interval = 100 * time.Millisecond
		}
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = w.Check(ctx)
		}
	}
}

func (w *EgressContinuityWitness) Binding() ContinuityBinding {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.binding
}

func (w *EgressContinuityWitness) GapDetected() (bool, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gapDetected, w.gapReason
}

// Check performs an immediate kernel nftables + handle + boot continuity check.
// Once GapDetected latches true, subsequent healthy snapshots NEVER clear it.
func (w *EgressContinuityWitness) Check(ctx context.Context) error {
	now := w.now().UTC()
	curBoot, bootErr := w.bootID()
	handles, nftErr := InspectNoDirectPathNFTables(ctx, w.spec, w.reader)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.gapDetected {
		return ErrContinuityBroken
	}
	if bootErr != nil || curBoot != w.binding.BootID {
		w.gapDetected = true
		w.gapReason = "host_boot_id_changed"
		return ErrContinuityBroken
	}
	if nftErr != nil || handles.TableHandle <= 0 || len(handles.RuleHandles) == 0 {
		w.gapDetected = true
		w.gapReason = "nftables_enforcement_interrupted"
		return ErrContinuityBroken
	}
	if !w.started {
		w.started = true
		w.startedAt = now
		w.lastVerified = now
		w.checkCount = 1
		w.tableHandle = handles.TableHandle
		w.ruleHandles = append([]int64(nil), handles.RuleHandles...)
		return nil
	}
	if now.Sub(w.lastVerified) > w.maxGap {
		w.gapDetected = true
		w.gapReason = "continuity_verification_gap_exceeded"
		return ErrContinuityBroken
	}
	if handles.TableHandle != w.tableHandle || !slices.Equal(handles.RuleHandles, w.ruleHandles) {
		w.gapDetected = true
		w.gapReason = "nftables_table_or_rule_handles_recreated"
		return ErrContinuityBroken
	}
	w.lastVerified = now
	w.checkCount++
	return nil
}

// Attest executes a live Check and signs a fresh ContinuityEnvelope ONLY if
// enforcement has remained unbroken from StartedAt through mustCoverThrough.
func (w *EgressContinuityWitness) Attest(ctx context.Context, challenge string, mustCoverThrough time.Time) (ContinuityEnvelope, error) {
	if !validHex32(challenge) {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	if err := w.Check(ctx); err != nil {
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	w.mu.Lock()
	if w.gapDetected || !w.started || !w.binding.Valid() || (!mustCoverThrough.IsZero() && w.lastVerified.Before(mustCoverThrough)) {
		w.mu.Unlock()
		return ContinuityEnvelope{}, ErrContinuityBroken
	}
	now := w.now().UTC()
	if now.Before(w.lastVerified) {
		now = w.lastVerified
	}
	stmt := ContinuityStatement{
		Version:           ContinuityProofVersion,
		LeaseID:           w.leaseID,
		AllocationSHA256:  w.binding.AllocationSHA256,
		RunnerID:          w.binding.RunnerID,
		RunnerName:        w.binding.RunnerName,
		OwnerIncarnation:  w.binding.OwnerIncarnation,
		PolicyDigest:      w.binding.PolicyDigest,
		TableName:         w.binding.TableName,
		BootID:            w.binding.BootID,
		TableHandle:       w.tableHandle,
		RuleHandles:       append([]int64(nil), w.ruleHandles...),
		StartedAt:         w.startedAt,
		ContinuousThrough: w.lastVerified,
		LastVerifiedAt:    w.lastVerified,
		CheckCount:        w.checkCount,
		MaxGapMillis:      w.maxGap.Milliseconds(),
		Challenge:         challenge,
		ObservedAt:        now,
		ExpiresAt:         now.Add(w.sigWin),
	}
	w.mu.Unlock()
	return SignContinuityStatement(stmt, w.signer)
}

// PublicKey returns the witness's Ed25519 public key for pinned verification.
func (w *EgressContinuityWitness) PublicKey() ed25519.PublicKey {
	return w.signer.Public().(ed25519.PublicKey)
}

func makeNFTJSONWithHandles(spec MediatedEgressSpec, handleBase int64) ([]byte, error) {
	objs, err := CompileNoDirectPathNFTables(spec)
	if err != nil {
		return nil, err
	}
	out := make([]nftObj, 0, len(objs)+1)
	out = append(out, nftObj{"metainfo": nftObj{"version": "1.1.1", "json_schema_version": 1}})
	for i, o := range objs {
		raw, _ := json.Marshal(o)
		var cp nftObj
		_ = json.Unmarshal(raw, &cp)
		for _, v := range cp {
			if m, ok := v.(map[string]any); ok {
				m["handle"] = handleBase + int64(i)
			}
		}
		out = append(out, cp)
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(nftObj{"nftables": out}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
