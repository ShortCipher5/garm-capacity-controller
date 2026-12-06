package incussetup

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
)

func monitorFixture(now time.Time) (Tier2MonitorTarget, Tier2MonitorInventory, Tier2MonitorRoster) {
	pin := func(ch string) string { return strings.Repeat(ch, 64) }
	boot := "0832bd77-2000-4000-8000-cecf31bbab10"
	e := enrolledmonitoring.Enrollment{HostID: "fixture", ReviewID: "review", ReviewRevision: pin("3"), ConnectionID: "client", ConnectionRevision: 1, OriginSHA256: pin("4"), ScopeSHA256: pin("5"), DaemonSPKISHA256: pin("6"), IncusClientSPKISHA256: pin("7")}
	opt := enrolledmonitoring.OptIn{Enabled: true, Enrollment: e, Observer: enrolledmonitoring.Observer{Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode, BootID: boot, ServerSPKISHA256: pin("a"), ClientSPKISHA256: pin("b")}}
	return Tier2MonitorTarget{HostID: e.HostID, MachineIDSHA256: pin("1"), BootID: boot, Collector: Tier2PressureCollector, ArtifactSHA256: pin("2"), Activation: Tier2MonitorFixedSSH, Enrollment: e},
		Tier2MonitorInventory{HostID: e.HostID, MachineIDSHA256: pin("1"), BootID: boot, Collector: Tier2PressureCollector, ArtifactSHA256: pin("2"), Activation: Tier2MonitorFixedSSH, ObservedAt: now, Complete: true, Installed: true, ActivationKnown: true, Active: true},
		Tier2MonitorRoster{CheckedAt: now, OptIn: opt}
}

func TestTier2MonitorStates(t *testing.T) {
	now := time.Unix(12000, 0)
	table := []struct {
		name   string
		want   Tier2MonitorState
		action Tier2MonitorAction
		edit   func(*Tier2MonitorTarget, *Tier2MonitorInventory, *Tier2MonitorRoster, *time.Time)
	}{
		{"ready fixed-command has no resident PID", Tier2MonitorReady, "preserve", nil},
		{"positive exact absence", Tier2MonitorAbsent, "review_install", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.Installed = false
			i.Active = false
			i.ArtifactSHA256 = ""
		}},
		{"empty incomplete inventory", Tier2MonitorUnknown, "verify_evidence", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.Installed = false
			i.Active = false
			i.ArtifactSHA256 = ""
			i.Complete = false
		}},
		{"occupied missing claim", Tier2MonitorUnknown, "verify_evidence", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.Installed = false
			i.Active = false
		}},
		{"installed fixed command missing exact wiring", Tier2MonitorInactive, "review_wiring", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.Active = false
		}},
		{"installed reviewed service stopped", Tier2MonitorInactive, "review_start", func(h *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			h.Activation = Tier2MonitorService
			i.Activation = h.Activation
			i.Active = false
		}},
		{"not enrolled needs authoritative absence", Tier2MonitorNotEnrolled, "review_enrollment", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, r *Tier2MonitorRoster, _ *time.Time) {
			r.Absent = true
			r.OptIn = enrolledmonitoring.OptIn{}
		}},
		{"expired roster", Tier2MonitorStale, "review_health", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, r *Tier2MonitorRoster, _ *time.Time) {
			r.CheckedAt = now.Add(-monitorEvidenceAge)
		}},
		{"exact stale sample", Tier2MonitorStale, "review_health", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, _ *Tier2MonitorRoster, s *time.Time) {
			*s = now.Add(-monitorEvidenceAge)
		}},
		{"future sample", Tier2MonitorHealthUnknown, "review_health", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, _ *Tier2MonitorRoster, s *time.Time) {
			*s = now.Add(time.Second)
		}},
		{"no exact enrollment expected", Tier2MonitorHealthUnknown, "review_health", func(h *Tier2MonitorTarget, _ *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			h.Enrollment = enrolledmonitoring.Enrollment{}
		}},
		{"same host and boot wrong connection revision", Tier2MonitorMismatch, "review_ownership", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, r *Tier2MonitorRoster, _ *time.Time) {
			r.OptIn.Enrollment.ConnectionRevision++
		}},
		{"different machine", Tier2MonitorMismatch, "review_ownership", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.MachineIDSHA256 = strings.Repeat("e", 64)
		}},
		{"different artifact", Tier2MonitorMismatch, "review_ownership", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.ArtifactSHA256 = strings.Repeat("e", 64)
		}},
		{"fixed SSH not allocated a role", Tier2MonitorMismatch, "review_ownership", func(_ *Tier2MonitorTarget, _ *Tier2MonitorInventory, r *Tier2MonitorRoster, _ *time.Time) {
			r.OptIn.Observer.Role = "garm-inventory"
		}},
		{"unknown artifact", Tier2MonitorHealthUnknown, "review_health", func(_ *Tier2MonitorTarget, i *Tier2MonitorInventory, _ *Tier2MonitorRoster, _ *time.Time) {
			i.ArtifactSHA256 = ""
		}},
	}
	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			target, i, r := monitorFixture(now)
			at := now
			if tt.edit != nil {
				tt.edit(&target, &i, &r, &at)
			}
			calls := 0
			got := inspectTier2Monitor(context.Background(), target, Tier2MonitorSources{
				Inventory: func(_ context.Context, actual Tier2MonitorTarget) (Tier2MonitorInventory, error) {
					if !reflect.DeepEqual(actual, target) {
						t.Fatal("target changed")
					}
					return i, nil
				},
				Roster: func(context.Context, Tier2MonitorTarget) (Tier2MonitorRoster, error) { return r, nil },
				LivePressure: func(context.Context, enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
					calls++
					return r.OptIn.Observer, at, nil
				},
			}, func() time.Time { return now })
			if got.State != tt.want || got.NextAction != tt.action {
				t.Fatalf("got %+v want %s/%s", got, tt.want, tt.action)
			}
			if calls != 0 && tt.want != Tier2MonitorReady && at.Equal(now) {
				t.Fatal("sample attempted without verified static authority")
			}
		})
	}
}

type monitorAuthority func(context.Context, string) (enrolledmonitoring.Review, error)

func (f monitorAuthority) Current(ctx context.Context, id string) (enrolledmonitoring.Review, error) {
	return f(ctx, id)
}

type monitorSampler func(context.Context) (enrolledmonitoring.Sample[struct{}], error)

func (f monitorSampler) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[struct{}], error) {
	return f(ctx)
}

func TestTier2MonitorRequiresLiveGateAndFreshAuthority(t *testing.T) {
	now := time.Now()
	target, i, r := monitorFixture(now)
	for _, replace := range []bool{false, true} {
		n := 0
		authority := monitorAuthority(func(_ context.Context, host string) (enrolledmonitoring.Review, error) {
			if host != target.HostID {
				t.Fatalf("wrong host: %q", host)
			}
			n++
			g := uint64(1)
			if n > 1 && replace {
				g++
			}
			return enrolledmonitoring.Review{Allowed: true, Generation: g, Enrollment: r.OptIn.Enrollment, Observer: r.OptIn.Observer, IncusAt: now, ObserverAt: now}, nil
		})
		sampler := monitorSampler(func(context.Context) (enrolledmonitoring.Sample[struct{}], error) {
			return enrolledmonitoring.Sample[struct{}]{Observer: r.OptIn.Observer, ObservedAt: time.Now()}, nil
		})
		s := Tier2MonitorSources{
			Inventory:    func(context.Context, Tier2MonitorTarget) (Tier2MonitorInventory, error) { return i, nil },
			Roster:       func(context.Context, Tier2MonitorTarget) (Tier2MonitorRoster, error) { return r, nil },
			LivePressure: Tier2PressureGateProbe[struct{}](authority, sampler),
		}
		want := Tier2MonitorReady
		if replace {
			want = Tier2MonitorHealthUnknown
		}
		if got := InspectTier2Monitor(context.Background(), target, s); got.State != want || n != 2 {
			t.Fatalf("replace %v got %+v reviews %d", replace, got, n)
		}
		s.Roster = func(context.Context, Tier2MonitorTarget) (Tier2MonitorRoster, error) {
			return Tier2MonitorRoster{}, errors.New("authority unavailable")
		}
		if got := InspectTier2Monitor(context.Background(), target, s); got.State != Tier2MonitorHealthUnknown || n != 2 {
			t.Fatalf("missing source must not install, enroll or sample: %+v", got)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got := InspectTier2Monitor(ctx, target, s); got.State != Tier2MonitorUnknown || n != 2 {
			t.Fatalf("cancel: %+v", got)
		}
	}
}
