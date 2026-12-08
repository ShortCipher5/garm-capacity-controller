//go:build linux

package jobcounters

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

type stubHeldWorkload struct {
	resourceID string
	domainID   string
	policy     string
	runtime    cihealth.StockRunnerIncarnation
	createdAt  time.Time
	allocAt    time.Time
	dev, ino   uint64
	initPID    int
	openDir    string
	openedFile *os.File
	openCalls  atomic.Int32
	current    atomic.Bool
}

func newStubHeldWorkload(t *testing.T, boot string, ticks uint64) *stubHeldWorkload {
	t.Helper()
	now := time.Now().UTC()
	w := &stubHeldWorkload{
		resourceID: "55555555-5555-4555-8555-555555555555",
		domainID:   strings.Repeat("a", 64),
		policy:     strings.Repeat("b", 64),
		runtime: cihealth.StockRunnerIncarnation{
			PeerFingerprint:   strings.Repeat("3", 64),
			Member:            "member-a",
			Project:           "default",
			InstanceName:      "runner-one",
			UUID:              "55555555-5555-4555-8555-555555555555",
			Generation:        "66666666-6666-4666-8666-666666666666",
			BootID:            boot,
			ProcessStartTicks: ticks,
			StartedAt:         now.Add(-time.Minute),
		},
		createdAt: now.Add(-2 * time.Minute),
		allocAt:   now.Add(-time.Minute),
		dev:       7,
		ino:       99,
		initPID:   4242,
		openDir:   t.TempDir(),
	}
	w.current.Store(true)
	return w
}

func (w *stubHeldWorkload) ResourceID() string                                  { return w.resourceID }
func (w *stubHeldWorkload) DomainID() string                                    { return w.domainID }
func (w *stubHeldWorkload) PolicyDigest() string                                { return w.policy }
func (w *stubHeldWorkload) RuntimeIncarnation() cihealth.StockRunnerIncarnation { return w.runtime }
func (w *stubHeldWorkload) InstanceCreatedAt() time.Time                        { return w.createdAt }
func (w *stubHeldWorkload) AllocationObservedAt() time.Time                     { return w.allocAt }
func (w *stubHeldWorkload) CgroupIdentity() (uint64, uint64)                    { return w.dev, w.ino }
func (w *stubHeldWorkload) Current() bool                                       { return w.current.Load() }
func (w *stubHeldWorkload) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	w.openCalls.Add(1)
	if ctx == nil || ctx.Err() != nil || !w.current.Load() {
		return 0, nil, ErrProducer
	}
	f, err := os.Open(w.openDir)
	if err != nil {
		return 0, nil, err
	}
	w.openedFile = f
	return w.initPID, f, nil
}

func stubHostCgroup(t *testing.T, dev, ino uint64, alive *atomic.Bool) {
	t.Helper()
	oldConfirm, oldAlive := cgroupConfirmer, cgroupAliveChecker
	cgroupConfirmer = func(f *os.File, pid int) (uint64, uint64, error) {
		if f == nil || pid <= 1 {
			return 0, 0, ErrProducer
		}
		if _, err := f.Stat(); err != nil {
			return 0, 0, ErrProducer
		}
		return dev, ino, nil
	}
	cgroupAliveChecker = func(f *os.File, d, i uint64) bool {
		if f == nil || d != dev || i != ino {
			return false
		}
		if alive != nil && !alive.Load() {
			return false
		}
		_, err := f.Stat()
		return err == nil
	}
	t.Cleanup(func() {
		cgroupConfirmer, cgroupAliveChecker = oldConfirm, oldAlive
	})
}

func TestNewNativeHeldWorkloadRefusesUnretainedOrMissingOwner(t *testing.T) {
	var zero nativeapi.GuestCounterOrigin
	if w, err := NewNativeHeldWorkload(zero, nil); !errors.Is(err, ErrProducer) || w != nil {
		t.Fatalf("nil owner hook accepted: %v", err)
	}
	if w, err := NewNativeHeldWorkload(zero, func() bool { return false }); !errors.Is(err, ErrProducer) || w != nil {
		t.Fatalf("stale owner hook accepted: %v", err)
	}
	if w, err := NewNativeHeldWorkload(zero, func() bool { return true }); !errors.Is(err, ErrProducer) || w != nil {
		t.Fatalf("unretained GuestCounterOrigin accepted: %v", err)
	}
}

func TestEstablishOriginalCustodyRefusesBeforeRegistrationOnPhysicalMismatch(t *testing.T) {
	const boot = "11111111-2222-4333-8444-555555555555"
	const ticks uint64 = 424242
	stubEpoch(t, boot, ticks)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	for name, tc := range map[string]struct {
		ctx      context.Context
		mutate   func(*stubHeldWorkload)
		dev, ino uint64
	}{
		"canceled ctx":             {ctx: canceled, dev: 7, ino: 99},
		"stale workload":           {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.current.Store(false) }, dev: 7, ino: 99},
		"boot id mismatch":         {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.runtime.BootID = "99999999-2222-4333-8444-555555555555" }, dev: 7, ino: 99},
		"invalid boot id":          {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.runtime.BootID = "not-a-uuid" }, dev: 7, ino: 99},
		"start ticks mismatch":     {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.runtime.ProcessStartTicks++ }, dev: 7, ino: 99},
		"cgroup identity mismatch": {ctx: context.Background(), dev: 7, ino: 100},
		"uuid resource mismatch":   {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.runtime.UUID = "99999999-9999-4999-8999-999999999999" }, dev: 7, ino: 99},
		"created after started":    {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.createdAt = w.runtime.StartedAt.Add(time.Second) }, dev: 7, ino: 99},
		"missing domain":           {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.domainID = "" }, dev: 7, ino: 99},
		"missing policy":           {ctx: context.Background(), mutate: func(w *stubHeldWorkload) { w.policy = "" }, dev: 7, ino: 99},
	} {
		t.Run(name, func(t *testing.T) {
			stubHostCgroup(t, tc.dev, tc.ino, nil)
			w := newStubHeldWorkload(t, boot, ticks)
			if tc.mutate != nil {
				tc.mutate(w)
			}
			// Passing empty store/source triggers failure only if physical checks pass;
			// here physical checks must reject first and close any duplicated fd.
			custody, err := EstablishOriginalCustody(tc.ctx, w, &admission.SQLiteStore{}, "permit-1", &demandrepair.CIHealthSource{})
			if !errors.Is(err, ErrProducer) || custody != nil {
				t.Fatalf("expected ErrProducer for %s, got custody=%v err=%v", name, custody, err)
			}
			if w.openedFile != nil {
				if _, statErr := w.openedFile.Stat(); statErr == nil {
					t.Fatalf("failed establish leaked opened workload descriptor for %s", name)
				}
			}
		})
	}

	// Ordinary non-cgroup directory must fail with real confirmHeldCgroup.
	t.Run("ordinary directory fails real cgroup check", func(t *testing.T) {
		w := newStubHeldWorkload(t, boot, ticks)
		custody, err := EstablishOriginalCustody(context.Background(), w, &admission.SQLiteStore{}, "permit-1", &demandrepair.CIHealthSource{})
		if !errors.Is(err, ErrProducer) || custody != nil {
			t.Fatalf("ordinary directory accepted: %v", err)
		}
		if w.openedFile != nil {
			if _, statErr := w.openedFile.Stat(); statErr == nil {
				t.Fatal("failed real cgroup check leaked opened descriptor")
			}
		}
	})
}

type stubRegistrationHandle struct {
	facts      admission.NativeCounterRegistrationFacts
	revoked    atomic.Bool
	bindActive func(demandrepair.ActiveRunnerAssignment) (admission.NativeCounterAssignment, bool)
}

func (r *stubRegistrationHandle) Current() bool { return !r.revoked.Load() }
func (r *stubRegistrationHandle) Revoke()       { r.revoked.Store(true) }
func (r *stubRegistrationHandle) Facts() (admission.NativeCounterRegistrationFacts, bool) {
	if r.revoked.Load() {
		return admission.NativeCounterRegistrationFacts{}, false
	}
	return r.facts, true
}
func (r *stubRegistrationHandle) BindActive(receipt demandrepair.ActiveRunnerAssignment) (admission.NativeCounterAssignment, bool) {
	if r.revoked.Load() || r.bindActive == nil {
		return admission.NativeCounterAssignment{}, false
	}
	return r.bindActive(receipt)
}

func matchingRegistrationFacts(w *stubHeldWorkload) admission.NativeCounterRegistrationFacts {
	row := producerRow()
	enrolled := producerEnrolled(row)
	return admission.NativeCounterRegistrationFacts{
		PermitID:     "permit-1",
		ResourceID:   w.resourceID,
		DomainID:     w.domainID,
		PolicyDigest: w.policy,
		InstanceName: w.runtime.InstanceName,
		Enrolled:     enrolled,
		Row:          row,
		BoundAt:      time.Now().UTC().Add(-30 * time.Second),
	}
}

func TestOriginalCustodyDrivesDossierCurrentAndRevocation(t *testing.T) {
	const boot = "11111111-2222-4333-8444-555555555555"
	const ticks uint64 = 424242
	stubEpoch(t, boot, ticks)

	openMatching := func(t *testing.T) (*OriginalCustody, *stubHeldWorkload, *stubRegistrationHandle, *atomic.Bool, context.CancelFunc) {
		t.Helper()
		alive := &atomic.Bool{}
		alive.Store(true)
		stubHostCgroup(t, 7, 99, alive)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		w := newStubHeldWorkload(t, boot, ticks)
		reg := &stubRegistrationHandle{facts: matchingRegistrationFacts(w)}
		c, err := establishOriginalCustodyWithOpener(ctx, w, "permit-1", func(_ context.Context, permit, resourceID string) (admission.NativeCounterRegistration, counterRegistrationHandle, error) {
			if permit != "permit-1" || resourceID != w.resourceID {
				return admission.NativeCounterRegistration{}, nil, admission.ErrNativeJob
			}
			return admission.NativeCounterRegistration{}, reg, nil
		})
		if err != nil {
			t.Fatalf("valid original handoff failed: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c, w, reg, alive, cancel
	}

	t.Run("valid handoff opens producer and verifies dossier", func(t *testing.T) {
		c, w, reg, _, _ := openMatching(t)
		if !c.Current() || c.OriginalResourceID() != w.resourceID || !reg.Current() {
			t.Fatal("valid custody not current")
		}
		d, err := c.DossierFor(producerJob)
		if err != nil || d.OriginalResourceID != w.resourceID || d.RunnerAgentID != reg.facts.Row.AgentID ||
			d.Runtime != w.runtime || d.Cgroup == nil || d.Current == nil || !d.Current() {
			t.Fatalf("unexpected dossier from valid custody: %+v err=%v", d, err)
		}
		p, err := c.OpenProducer(context.Background(), producerJob)
		if err != nil || p == nil {
			t.Fatalf("OpenProducer failed from valid custody: %v", err)
		}
		if _, ok := p.attest(); !ok {
			t.Fatal("producer opened from valid custody did not attest")
		}
		// Wrong repository / source must be refused.
		wrongRepo := producerJob
		wrongRepo.Attempt.RepositoryID++
		if _, err := c.DossierFor(wrongRepo); !errors.Is(err, ErrProducer) {
			t.Fatalf("wrong repo accepted: %v", err)
		}
		wrongSource := producerJob
		wrongSource.Attempt.Source = "other"
		if _, err := c.DossierFor(wrongSource); !errors.Is(err, ErrProducer) {
			t.Fatalf("wrong source accepted: %v", err)
		}
	})

	t.Run("physical mismatch never opens ledger registration", func(t *testing.T) {
		stubHostCgroup(t, 7, 100, nil) // cgroup ino mismatch
		w := newStubHeldWorkload(t, boot, ticks)
		openedReg := false
		c, err := establishOriginalCustodyWithOpener(context.Background(), w, "permit-1", func(context.Context, string, string) (admission.NativeCounterRegistration, counterRegistrationHandle, error) {
			openedReg = true
			return admission.NativeCounterRegistration{}, &stubRegistrationHandle{facts: matchingRegistrationFacts(w)}, nil
		})
		if !errors.Is(err, ErrProducer) || c != nil || openedReg {
			t.Fatalf("registration opened before physical identity was proven: openedReg=%v err=%v", openedReg, err)
		}
	})

	t.Run("same-name replacement and scope mismatches refused and revoked", func(t *testing.T) {
		stubHostCgroup(t, 7, 99, nil)
		for caseName, mutate := range map[string]func(*admission.NativeCounterRegistrationFacts){
			"same-name replacement resource": func(f *admission.NativeCounterRegistrationFacts) {
				f.ResourceID = "99999999-9999-4999-8999-999999999999"
			},
			"domain mismatch":        func(f *admission.NativeCounterRegistrationFacts) { f.DomainID = strings.Repeat("9", 64) },
			"policy mismatch":        func(f *admission.NativeCounterRegistrationFacts) { f.PolicyDigest = strings.Repeat("8", 64) },
			"instance name mismatch": func(f *admission.NativeCounterRegistrationFacts) { f.InstanceName = "runner-two" },
			"zero agent id":          func(f *admission.NativeCounterRegistrationFacts) { f.Row.AgentID = 0 },
		} {
			t.Run(caseName, func(t *testing.T) {
				w := newStubHeldWorkload(t, boot, ticks)
				facts := matchingRegistrationFacts(w)
				mutate(&facts)
				reg := &stubRegistrationHandle{facts: facts}
				c, err := establishOriginalCustodyWithOpener(context.Background(), w, "permit-1", func(context.Context, string, string) (admission.NativeCounterRegistration, counterRegistrationHandle, error) {
					return admission.NativeCounterRegistration{}, reg, nil
				})
				if !errors.Is(err, ErrProducer) || c != nil {
					t.Fatalf("mismatched registration accepted for %s: %v", caseName, err)
				}
				if reg.Current() {
					t.Fatalf("mismatched registration was not revoked for %s", caseName)
				}
				if w.openedFile != nil {
					if _, statErr := w.openedFile.Stat(); statErr == nil {
						t.Fatalf("failed handoff leaked descriptor for %s", caseName)
					}
				}
			})
		}
	})

	for caseName, breakCustody := range map[string]func(*OriginalCustody, *stubHeldWorkload, *stubRegistrationHandle, *atomic.Bool, context.CancelFunc){
		"stale owner workload loss": func(_ *OriginalCustody, w *stubHeldWorkload, _ *stubRegistrationHandle, _ *atomic.Bool, _ context.CancelFunc) {
			w.current.Store(false)
		},
		"lost cgroup descriptor": func(c *OriginalCustody, _ *stubHeldWorkload, _ *stubRegistrationHandle, _ *atomic.Bool, _ context.CancelFunc) {
			_ = c.cgroup.Close()
		},
		"cgroup unlinked": func(_ *OriginalCustody, _ *stubHeldWorkload, _ *stubRegistrationHandle, alive *atomic.Bool, _ context.CancelFunc) {
			alive.Store(false)
		},
		"restart or custody ctx canceled": func(_ *OriginalCustody, _ *stubHeldWorkload, _ *stubRegistrationHandle, _ *atomic.Bool, cancel context.CancelFunc) {
			cancel()
		},
		"external registration revocation": func(_ *OriginalCustody, _ *stubHeldWorkload, reg *stubRegistrationHandle, _ *atomic.Bool, _ context.CancelFunc) {
			reg.Revoke()
		},
		"explicit custody revoke": func(c *OriginalCustody, _ *stubHeldWorkload, _ *stubRegistrationHandle, _ *atomic.Bool, _ context.CancelFunc) {
			c.Revoke()
		},
	} {
		t.Run("revocation latches on "+caseName, func(t *testing.T) {
			c, w, reg, alive, cancel := openMatching(t)
			d, err := c.DossierFor(producerJob)
			if err != nil || !d.Current() {
				t.Fatalf("initial dossier not current: %v", err)
			}
			p, err := c.OpenProducer(context.Background(), producerJob)
			if err != nil {
				t.Fatal(err)
			}
			breakCustody(c, w, reg, alive, cancel)
			if d.Current() {
				t.Fatalf("Dossier.Current stayed true after %s", caseName)
			}
			if reg.Current() {
				t.Fatalf("NativeCounterRegistration was not revoked after %s", caseName)
			}
			if _, ok := p.attest(); ok {
				t.Fatalf("Producer still attested after %s", caseName)
			}
			// Even if the underlying workload hook flaps back true, revocation must stay latched.
			w.current.Store(true)
			alive.Store(true)
			if c.Current() || d.Current() {
				t.Fatalf("revoked custody revived after %s", caseName)
			}
			if _, err := c.DossierFor(producerJob); !errors.Is(err, ErrProducer) {
				t.Fatalf("revoked custody still minted dossier after %s", caseName)
			}
		})
	}

	var zero *OriginalCustody
	if zero.Current() {
		t.Fatal("nil OriginalCustody reported current")
	}
	if _, err := zero.DossierFor(producerJob); !errors.Is(err, ErrProducer) {
		t.Fatalf("nil OriginalCustody produced dossier: %v", err)
	}
}
