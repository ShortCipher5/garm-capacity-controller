//go:build linux && garm_disposable_qualification

package nativeapi

import (
	"context"
	"crypto/ed25519"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// staticFirstProtectedBootReview carries separately reviewed expectations,
// never the approver key or native authority. The pinned stage already owns
// the approver and the detached signature covers its canonical resource plan.
// Image/init/profile pins are policy checks, not installed-image readback.
type staticFirstProtectedBootReview struct {
	planDigest, pool, fingerprint, initSHA, quotaHelperSHA string
	profiles                                               []string
	budgets                                                nativezfs.CategoryBudgets
}

func bootReviewPin(v string) bool {
	return hash(v) && v != strings.Repeat("0", 64)
}

func (r staticFirstProtectedBootReview) matches(s *stagedQualificationState, plan ResourcePlan) bool {
	if s == nil || !bootReviewPin(r.planDigest) || r.planDigest != plan.Digest() || r.planDigest != s.planDigest ||
		!plan.uplink || plan.domain != s.policy.DomainID() || plan.policy != s.policy.Digest() ||
		s.policy.spec.Version != PartitionPolicyVersion || !s.policy.Protected() || len(s.policy.spec.Pools) != 1 ||
		!bootReviewPin(r.fingerprint) || !bootReviewPin(r.initSHA) || !bootReviewPin(r.quotaHelperSHA) ||
		r.quotaHelperSHA != s.quotaHelperSHA || r.budgets.Runtime != s.budgets.Runtime ||
		!maps.Equal(r.budgets.Categories, s.budgets.Categories) {
		return false
	}
	pool, ok := s.policy.spec.Pools[r.pool]
	return ok && pool.ProtectedImage != nil && pool.Fingerprint == r.fingerprint &&
		pool.ProtectedImage.InitSHA256 == r.initSHA && slices.Equal(pool.ExpectedProfiles, r.profiles)
}

// staticFirstProtectedBootGate only rejects malformed or incomplete input to
// an eventual outer test factory. It doesn't open files, run any code on a
// host, reserve/consume a phase, pass through a callback, or return a Client.
// The existing staged driver's finish still rechecks live custody; the
// outer authentic owner, runner registration and cleanup are not supplied
// by this gate.
func staticFirstProtectedBootGate(ctx context.Context, driver stagedQualificationDriver, plan ResourcePlan, review staticFirstProtectedBootReview, approval [ed25519.SignatureSize]byte) error {
	s := driver.state
	if ctx == nil || ctx.Err() != nil || s == nil || s.ctx == nil || s.ctx.Err() != nil || s.spent.Load() {
		return ErrNative
	}
	deadline, bounded := ctx.Deadline()
	original, originalBounded := s.ctx.Deadline()
	if !bounded || !originalBounded || !time.Now().Before(deadline) || deadline.After(original) {
		return ErrNative
	}
	if !review.matches(s, plan) || !s.verifiesPlanApproval(approval) {
		return ErrPolicy
	}
	if s.staged == nil {
		return ErrNative
	}
	zfs, egress := s.storage.Record(), s.egress.Record()
	birth := s.staged.Birth().BirthID
	if !bootReviewPin(birth) || birth != plan.domain || zfs.CapsuleID != birth || zfs.Dataset != plan.parent ||
		zfs.UserNamespace == 0 || egress.BirthID != birth || egress.Namespace == 0 ||
		egress.PolicyDigest != s.policy.spec.EgressDigest || egress.PolicyDigest != s.egress.Policy().Digest() ||
		nativezfs.ValidateCategoryBudgets(zfs.QuotaBytes, s.budgets) != nil ||
		ctx.Err() != nil || s.ctx.Err() != nil || s.spent.Load() {
		return ErrNative
	}
	return nil
}

func TestStaticFirstProtectedBootGateRefusesBeforeAnyPhaseConsumption(t *testing.T) {
	base, network := egressFixture(t)
	spec := base.spec
	spec.Version, spec.DomainID, spec.EgressDigest = PartitionPolicyVersion, "", ""
	pool := spec.Pools["pool"]
	pool.ZFSDataset = ""
	pool.ExpectedProfiles = []string{"first", "second"}
	spec.Pools = map[string]Pool{"pool": pool}
	policy, plan, err := compileCapsuleQualificationPlan(spec, nativezfs.Record{CapsuleID: strings.Repeat("a", 64), Dataset: "tank/static-review-only"}, network)
	if err != nil {
		t.Fatal(err)
	}
	orig, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	expired, stopExpired := context.WithTimeout(t.Context(), -time.Second)
	defer stopExpired()
	wider, stopWider := context.WithTimeout(t.Context(), 2*time.Minute)
	defer stopWider()
	s := &stagedQualificationState{ctx: orig, policy: policy, planDigest: plan.Digest(), quotaHelperSHA: strings.Repeat("b", 64), staged: &nativecapsule.Staged{}}
	driver := stagedQualificationDriver{state: s}
	// This is only canonical policy/plan data. No approver, held storage or
	// network object, or successful guest result is constructed by the test.
	review := staticFirstProtectedBootReview{planDigest: plan.Digest(), pool: "pool", fingerprint: pool.Fingerprint, initSHA: pool.ProtectedImage.InitSHA256,
		quotaHelperSHA: s.quotaHelperSHA, profiles: slices.Clone(pool.ExpectedProfiles), budgets: s.budgets}
	if !review.matches(s, plan) {
		t.Fatal("unchanged canonical planning data did not match")
	}
	for name, change := range map[string]func(*staticFirstProtectedBootReview){
		"absent plan":  func(r *staticFirstProtectedBootReview) { r.planDigest = "" },
		"changed plan": func(r *staticFirstProtectedBootReview) { r.planDigest = strings.Repeat("c", 64) },
		"foreign pool": func(r *staticFirstProtectedBootReview) { r.pool = "other" },
		"changed image": func(r *staticFirstProtectedBootReview) {
			replacement := "1"
			if strings.HasPrefix(r.fingerprint, replacement) {
				replacement = "2"
			}
			r.fingerprint = replacement + r.fingerprint[1:]
		},
		"absent init":     func(r *staticFirstProtectedBootReview) { r.initSHA = "" },
		"changed init":    func(r *staticFirstProtectedBootReview) { r.initSHA = strings.Repeat("e", 64) },
		"changed order":   func(r *staticFirstProtectedBootReview) { r.profiles = []string{"second", "first"} },
		"missing profile": func(r *staticFirstProtectedBootReview) { r.profiles = r.profiles[:1] },
		"changed helper":  func(r *staticFirstProtectedBootReview) { r.quotaHelperSHA = strings.Repeat("f", 64) },
		"changed budget":  func(r *staticFirstProtectedBootReview) { r.budgets.Runtime++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := review
			change(&changed)
			if changed.matches(s, plan) || staticFirstProtectedBootGate(orig, driver, plan, changed, [ed25519.SignatureSize]byte{}) != ErrPolicy {
				t.Fatal("changed review admitted")
			}
		})
	}
	for _, ctx := range []context.Context{nil, context.Background(), expired, wider} {
		if staticFirstProtectedBootGate(ctx, driver, plan, review, [ed25519.SignatureSize]byte{}) != ErrNative {
			t.Fatal("missing, expired or expanded deadline was accepted")
		}
	}
	if staticFirstProtectedBootGate(orig, driver, plan, review, [ed25519.SignatureSize]byte{}) != ErrPolicy || s.spent.Load() {
		t.Fatal("missing independent approval entered the one-shot execution phase")
	}
	if staticFirstProtectedBootGate(orig, stagedQualificationDriver{}, plan, review, [ed25519.SignatureSize]byte{}) != ErrNative {
		t.Fatal("missing staged preparation was accepted")
	}
	changedPlan := plan
	changedPlan.domain = strings.Repeat("b", 64)
	if review.matches(s, changedPlan) {
		t.Fatal("foreign plan was accepted even though digest field was copied")
	}
	s.ctx = context.Background()
	if staticFirstProtectedBootGate(orig, driver, plan, review, [ed25519.SignatureSize]byte{}) != ErrNative {
		t.Fatal("unbounded original preparation was accepted")
	}
	s.ctx = orig
	s.spent.Store(true)
	if staticFirstProtectedBootGate(orig, driver, plan, review, [ed25519.SignatureSize]byte{}) != ErrNative {
		t.Fatal("already-consumed preparation was accepted")
	}
}
