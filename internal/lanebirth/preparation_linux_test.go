//go:build linux

package lanebirth

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type preparationFixture struct {
	fixtureWriter
	row     admission.DirPreparation
	reports []admission.DirPreparationReceipt
	fail    bool
}

func (w *preparationFixture) ReadDirPreparation(_ context.Context, pool string) (admission.DirPreparation, error) {
	if pool == "" {
		return admission.DirPreparation{}, ErrHeld
	}
	return w.row, nil
}
func (w *preparationFixture) ReportDirPreparation(_ context.Context, r admission.DirPreparationReceipt) error {
	w.reports = append(w.reports, r)
	if w.fail {
		return ErrHeld
	}
	return nil
}

func TestPreparationRequiresDurableMatchingScopeAndRecoversPaused(t *testing.T) {
	ctx := context.Background()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := func(v string) string { return strings.Repeat(v, 64) }
	lane := laneprovision.LaneKey{Controller: "controller", GroupID: "22222222-2222-4222-8222-222222222222", Host: "fixture", Pool: "33333333-3333-4333-8333-333333333333", Epoch: 1}
	row := admission.DirPreparation{ID: hash("a"), Pool: lane.Pool, Host: lane.Host, Repository: "11111111-1111-4111-8111-111111111111", GroupID: lane.GroupID, State: "preparing", Profile: "small", RequestKey: lane.AllocationID(), Controller: lane.Controller, LineageID: hash("d"), PublicKey: hex.EncodeToString(pub), Epoch: 1, Generation: 7, Size: admission.Resources{Runners: 1, CPU: 1000, RAM: 512, Disk: 1024}, Sequence: 1}
	w := &preparationFixture{row: row}
	w.status = tier1writer.DirLaneAuthority{Generation: 7, ControllerID: lane.Controller, LineageID: row.LineageID, Provisioning: true}
	p := Platform{Writer: w, PoolScoped: true, Fence: &lostAckFence{}, Spec: dircustody.HostGenerationSpec{
		Storage:    dircustody.AllocateSpec{Host: lane.Host, GroupID: lane.GroupID, GARMPoolID: lane.Pool, Controller: lane.Controller, RepositoryID: row.Repository, AllocatedBytes: 1 << 30, BackingDirectory: "/fixture"},
		Onboarding: dircustody.OnboardingConfig{Host: lane.Host, MinFreeBytes: 42, BackingDirectory: "/fixture"},
	}}
	created, recovered, withdrawn := 0, 0, 0
	ops := preparationOps{
		ready: func(context.Context) error { return nil },
		prepare: func(_ context.Context, s dircustody.HostGenerationSpec, id string) (string, error) {
			if s.Storage.AllocationID != row.RequestKey || s.Epoch != 1 || s.PreviousSHA256 != "" || id != row.ID || s.Onboarding.MinFreeBytes != 42 {
				t.Fatal("changed physical identity")
			}
			created++
			return hash("b"), nil
		},
		recover: func(_ context.Context, _ dircustody.HostGenerationSpec, id string) (string, error) {
			if created == 0 || id != row.ID {
				return "", ErrHeld
			}
			recovered++
			return hash("b"), nil
		},
		withdraw: func(_ context.Context, _ dircustody.HostGenerationSpec, id, digest string) (string, error) {
			if digest != hash("b") || id != row.ID {
				t.Fatal("wrong withdrawal")
			}
			withdrawn++
			return hash("c"), nil
		},
	}
	poll := func() error { return p.pollPreparation(ctx, key, ops) }
	for _, mutate := range []func(*admission.DirPreparation){
		func(r *admission.DirPreparation) { r.Generation++ },
		func(r *admission.DirPreparation) { r.LineageID = hash("1") },
		func(r *admission.DirPreparation) { r.RequestKey = hash("2") },
		func(r *admission.DirPreparation) { r.Pool = "foreign" },
		func(r *admission.DirPreparation) { r.PublicKey = hash("3") },
		func(r *admission.DirPreparation) { r.Repository = "other" },
		func(r *admission.DirPreparation) { r.Size.Disk-- },
		func(r *admission.DirPreparation) { r.Size.CPU = 0 },
		func(r *admission.DirPreparation) { r.State = "withdrawing" },
		func(r *admission.DirPreparation) {
			r.Epoch = 2
			next := lane
			next.Epoch = 2
			r.RequestKey = next.AllocationID()
		},
	} {
		w.row = row
		mutate(&w.row)
		if poll() == nil {
			t.Fatal("mismatched preparation authorized")
		}
	}
	w.row = row
	ready := ops.ready
	ops.ready = func(context.Context) error { w.row.Sequence++; return nil }
	if poll() == nil {
		t.Fatal("stale approval accepted")
	}
	w.row = row
	ops.ready = ready
	w.status.Provisioning = false
	if poll() == nil || created+withdrawn+recovered+len(w.reports) != 0 {
		t.Fatal("pause created storage")
	}
	w.status.Provisioning = true
	w.fail = true
	if poll() == nil || created != 1 || len(w.reports) != 1 {
		t.Fatal("lost acknowledgment not retained")
	}
	w.fail = false
	w.status.Provisioning = false
	if err := poll(); err != nil || created != 1 || recovered != 1 || len(w.reports) != 2 || w.reports[0] != w.reports[1] {
		t.Fatal("paused readback did not recover exact receipt")
	}
	w.row.State = "prepared"
	w.row.BackingDigest = hash("b")
	if err := poll(); err != nil || created != 1 || recovered != 1 || len(w.reports) != 2 {
		t.Fatal("prepared state repeated physical operation")
	}
	w.row.State = "withdrawing"
	w.row.Sequence++
	ops.ready = func(context.Context) error { return ErrHeld }
	if poll() == nil || withdrawn != 0 {
		t.Fatal("missing withdrawal verification accepted")
	}
	ops.withdrawalReady = func(context.Context) error { return ErrHeld }
	if poll() == nil || withdrawn != 0 {
		t.Fatal("failed withdrawal verification accepted")
	}
	ops.withdrawalReady = ready
	if err := poll(); err != nil || withdrawn != 1 || len(w.reports) != 3 {
		t.Fatal("withdrawal failed")
	}
	want, err := admission.SignDirPreparation(w.row, hash("c"), key)
	if err != nil || w.reports[2] != want {
		t.Fatal("unbound withdrawal")
	}
	w.row.CancelUnconfirmed = true
	w.row.BackingDigest = ""
	w.row.Sequence++
	ops.cancel = func(_ context.Context, s dircustody.HostGenerationSpec, id string) (string, error) {
		if id != row.ID || s.Storage.AllocationID != row.RequestKey {
			t.Fatal("cancel identity")
		}
		return hash("e"), nil
	}
	if err := poll(); err != nil || len(w.reports) != 4 || w.reports[3].Digest != hash("e") {
		t.Fatal("unacknowledged cancellation", err)
	}
	w.row = row
	w.row.CancelUnconfirmed = true
	if poll() == nil {
		t.Fatal("preparing original accepted cancellation")
	}
	w.row = row
	w.status.Provisioning = true
	ops.prepare = func(context.Context, dircustody.HostGenerationSpec, string) (string, error) {
		w.status.Generation++
		return hash("b"), nil
	}
	if poll() == nil || len(w.reports) != 4 {
		t.Fatal("reported after writer cutover")
	}
}
