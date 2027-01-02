//go:build linux

package dirphysicalinventory

import (
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

type Route struct {
	Commission                           dircustody.InitialHostCommission
	Onboard                              dircustody.OnboardingConfig
	Root, Storage, Backing, Mount, Slice string
	NativeSHA, StageSHA, LXCVersion      string
	Source                               dircustody.GenerationSource
	WriterKey                            ed25519.PublicKey
	OwnerJournal                         string
	OwnerPublic                          ed25519.PublicKey
	CustodyStatus                        func(context.Context) (dircustody.StatusReport, error)
}
type Host struct {
	Name, Machine string
	Services      []ProcessPolicy
	Routes        []Route
	// Recovery is an independently verified, strictly scoped same-plan graph.
	// A graph alone is never an authorization: RecoveryValid must revalidate
	// the original owner/reviewer and exact host floor on each side of a read.
	Recovery      *dirroster.Graph
	RecoveryValid func(context.Context) error
}

func slicePopulated(slice string) (bool, error) {
	raw, err := bounded(filepath.Join("/sys/fs/cgroup", slice, "cgroup.events"), 4096)
	if err != nil {
		return false, err
	}
	fields := strings.Fields(string(raw))
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "populated" {
			switch fields[i+1] {
			case "1":
				return true, nil
			case "0":
				return false, nil
			}
		}
	}
	return false, held
}

// A single original capsule owns one entire transient scope under its
// enrolled slice. A second scope, duplicate daemon or foreign PID keeps the
// host held. The native Unix read separately pins the exact daemon pidfd.
func originalDaemon(slice string, all map[int]process) (process, bool, error) {
	var daemon process
	scope := ""
	found := false
	for _, p := range all {
		if !inGroup(p.cgroup, slice) {
			continue
		}
		sub := strings.TrimPrefix(p.cgroup, slice+"/")
		top, _, _ := strings.Cut(sub, "/")
		if top == "" || !strings.HasSuffix(top, ".scope") || scope != "" && scope != top {
			return process{}, false, held
		}
		scope = top
		found = true
		if filepath.Base(p.exe) == "incusd" {
			if p.uid == 0 || daemon.pid != 0 || p.cgroup != slice+"/"+top && p.cgroup != slice+"/"+top+"/init.scope" {
				return process{}, false, held
			}
			daemon = p
		}
	}
	if found && daemon.pid == 0 {
		return process{}, false, held
	}
	return daemon, found, nil
}
func (r Route) terminal(e dircustody.HostGenerationEvidence) error {
	a := e.Result.Allocation
	t, err := writeranchor.ReadGenerationTerminal(r.Source.HandoffDirectory, e.Epoch, a, r.WriterKey)
	if err != nil {
		return err
	}
	if !t.Verify(e.Epoch, a, r.WriterKey) {
		return held
	}
	return nil
}
func (h Host) CheckMediaRoutes() error {
	if len(h.Routes) == 0 {
		return held
	}
	first := h.Routes[0]
	for _, r := range h.Routes {
		if r.Onboard.CheckFixedMedia() != nil {
			return held
		}
		if !slices.Equal(first.Onboard.FixedMedia, r.Onboard.FixedMedia) || len(first.Onboard.FixedMedia) > 0 && (first.NativeSHA != r.NativeSHA || first.StageSHA != r.StageSHA || first.LXCVersion != r.LXCVersion) {
			return held
		}
		for _, m := range r.Onboard.FixedMedia {
			for _, p := range []string{r.Root, r.Storage, r.Source.HandoffDirectory, r.Mount, r.Backing, r.OwnerJournal} {
				if inGroup(p, m.Root.Path) || inGroup(m.Root.Path, p) || inGroup(m.Backing, p) || inGroup(p, m.Backing) {
					return held
				}
			}
		}
	}
	return nil
}

// CheckUnbornMedia is a read-only diagnostic before the irreversible first
// host seal. It never emits a writer observation or opens a generation journal.
func (h Host) CheckUnbornMedia(ctx context.Context) error {
	if h.CheckMediaRoutes() != nil {
		return held
	}
	first := h.Routes[0]
	if len(first.Onboard.FixedMedia) == 0 || os.Geteuid() != 0 {
		return held
	}
	mounts := map[string]bool{}
	backing := map[string]bool{}
	for _, r := range h.Routes {
		mounts[r.Mount] = false
		backing[r.Backing] = true
	}
	return first.verifyStorageCensus(ctx, nil, backing, mounts)
}

func (h Host) Inventory(ctx context.Context) (dirinventory.Observation, error) {
	var zero dirinventory.Observation
	if ctx == nil || ctx.Err() != nil {
		return zero, held
	}
	// Authorization readback itself takes the original journal locks. Do it
	// before and after (not during) the full physical inventory transaction.
	if (h.Recovery == nil) != (h.RecoveryValid == nil) {
		return zero, held
	}
	expected := ""
	if h.Recovery != nil {
		expected = h.Recovery.Digest()
		if expected == "" || h.RecoveryValid(ctx) != nil {
			return zero, held
		}
	}
	obs, e := h.inventory(ctx)
	if e != nil {
		return zero, e
	}
	if h.Recovery != nil && (h.Recovery.Digest() != expected || obs.RecoveryRosterSHA256 != expected || h.RecoveryValid(ctx) != nil || h.Recovery.Digest() != expected) {
		return zero, held
	}
	return obs, nil
}
func (h Host) inventory(ctx context.Context) (dirinventory.Observation, error) {
	var zero dirinventory.Observation
	if ctx == nil || os.Geteuid() != 0 || len(h.Routes) == 0 || len(h.Routes) > 128 || h.CheckMediaRoutes() != nil {
		return zero, held
	}
	boot, err := nativecapsule.CommissioningBootID(h.Machine)
	if err != nil {
		return zero, err
	}
	var graph *dirroster.Graph
	if (h.Recovery == nil) != (h.RecoveryValid == nil) {
		return zero, held
	}
	if h.Recovery != nil {
		g := *h.Recovery
		if g.Validate() != nil || g.Host != h.Name || g.BootID != boot || g.HostIdentitySHA256 != h.Machine || len(h.Routes) != 1 || h.Routes[0].Commission.Scope.PoolID != g.PoolID {
			return zero, held
		}
		graph = &g
	}
	routes := slices.Clone(h.Routes)
	slices.SortFunc(routes, func(a, b Route) int { return strings.Compare(a.Root, b.Root) })
	var groups []string
	all := make([]*dircustody.InventoryJournal, 0, len(routes))
	defer func() {
		for _, j := range all {
			j.Close()
		}
	}()
	used := map[string]bool{}
	mounts := map[string]bool{}
	backing := map[string]bool{}
	first := routes[0]
	for _, r := range routes {
		if r.Commission.Scope.Host != h.Name || r.Commission.Scope.HostIdentitySHA256 != h.Machine || !strings.HasPrefix(r.Slice, "/") || strings.Count(r.Slice, "/") != 1 || !strings.HasSuffix(r.Slice, ".slice") {
			return zero, held
		}
		r.Commission.BootID = boot
		if err := dircustody.VerifyInventoryCommission(ctx, r.Onboard, r.Commission); err != nil {
			return zero, err
		}
		for _, p := range []string{r.Root, r.Storage, r.Source.HandoffDirectory, r.Slice, r.Mount} {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " \t\n\\") || used[p] {
				return zero, held
			}
			used[p] = true
		}
		if !filepath.IsAbs(r.Backing) || filepath.Clean(r.Backing) != r.Backing || strings.ContainsAny(r.Backing, " \t\n\\") {
			return zero, held
		}
		j, err := dircustody.OpenInventoryJournal(r.Root, r.Storage, r.Source.HandoffDirectory, r.Commission)
		if err != nil {
			return zero, err
		}
		all = append(all, j)
		groups = append(groups, r.Slice)
		backing[r.Backing] = true
		mounts[r.Mount] = false
	}
	var before map[int]process
	var beforeRecovery *recoveryScan
	if graph != nil {
		for _, j := range all {
			if len(j.History) != 0 {
				return zero, held
			}
		}
		before, beforeRecovery, err = hostProcessesRecovery(ctx, groups, h.Services, *graph)
	} else {
		before, err = hostProcesses(ctx, groups, h.Services)
	}
	if err != nil {
		return zero, err
	}
	obs := dirinventory.Observation{Host: h.Name, HostIdentitySHA256: h.Machine, BootID: boot, Generations: []dirinventory.Generation{}}
	active := map[string]allocationLoop{}
	for i, r := range routes {
		d, live, err := originalDaemon(r.Slice, before)
		if err != nil {
			return zero, err
		}
		populated, err := slicePopulated(r.Slice)
		if err != nil || populated != live {
			return zero, held
		}
		history := all[i].History
		if len(history) == 0 {
			if live {
				return zero, held
			}
			continue
		}
		e := history[len(history)-1]
		a := e.Result.Allocation
		paths := e.Result.Paths
		current, err := r.Source.Current(ctx)
		if err != nil || current.Epoch != e.Epoch || current.Result.Allocation != a {
			return zero, held
		}
		for _, prior := range history[:len(history)-1] {
			if r.terminal(prior) != nil {
				return zero, held
			}
		}
		if paths.SourceDirectory != r.Mount || paths.BackingDirectory != r.Backing || filepath.Dir(paths.BackingFile) != r.Backing || e.Platform.DaemonDevicePin.CgroupPath != "/sys/fs/cgroup"+r.Slice {
			return zero, held
		}
		var g dirinventory.Generation
		if live {
			if _, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, a, paths); err != nil {
				return zero, err
			}
			report := dircustody.PreflightPlatform(ctx, e.Platform, dircustody.Enrollment{Allocation: a, Paths: paths, PolicySHA256: e.Result.ExclusionPolicySHA256})
			if !report.Ready || report.CheckedPIDs == 0 {
				return zero, held
			}
			g, err = nativeapi.ReadDirCapsuleInventory(ctx, a, d.pid, d.uid, r.NativeSHA, r.LXCVersion)
			if err != nil {
				return zero, err
			}
			if _, dup := active[paths.BackingFile]; dup {
				return zero, held
			}
			active[paths.BackingFile] = allocationLoop{a.LoopIndex, unix.Mkdev(a.BackingFile.DeviceMajor, a.BackingFile.DeviceMinor), a.BackingFile.Inode, r.Mount, a.DeviceMapper.Present()}
			mounts[r.Mount] = true
		} else {
			g = dirinventory.Generation{Allocation: a, State: "retired", Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
			if err := r.terminal(e); errors.Is(err, os.ErrNotExist) {
				if r.CustodyStatus == nil {
					return zero, held
				}
				exit, err := nativeapi.ReadRetainedCapsuleExit(filepath.Join(r.OwnerJournal, a.ID, "native"), a, r.OwnerPublic)
				if err != nil {
					return zero, err
				}
				st, err := r.CustodyStatus(ctx)
				if err != nil {
					return zero, err
				}
				g, err = withdrawnOriginal(e, exit.ProcessRecord(), st)
				if err != nil {
					return zero, err
				}
			} else if err != nil {
				return zero, err
			}
		}
		obs.Generations = append(obs.Generations, g)
	}
	if err := first.verifyStorageCensus(ctx, active, backing, mounts); err != nil {
		return zero, err
	}
	var after map[int]process
	var afterRecovery *recoveryScan
	if graph != nil {
		after, afterRecovery, err = hostProcessesRecovery(ctx, groups, h.Services, *graph)
		if err != nil || len(obs.Generations) != 0 || len(after) != 0 || h.Recovery == nil || h.Recovery.Digest() != graph.Digest() {
			return zero, held
		}
		obs.RecoveryRosterSHA256 = graph.Digest()
		obs.RecoveryProcessSHA256 = recoveryEvidence(beforeRecovery, afterRecovery)
		if obs.RecoveryProcessSHA256 == "" {
			return zero, held
		}
	} else {
		after, err = hostProcesses(ctx, groups, h.Services)
	}
	if err != nil || !maps.Equal(before, after) || !obs.Complete() {
		return zero, held
	}
	return obs, nil
}

func withdrawnOriginal(e dircustody.HostGenerationEvidence, process string, st dircustody.StatusReport) (dirinventory.Generation, error) {
	a := e.Result.Allocation
	if st.State != "retired_published" || st.HoldReason != "" || st.AllocationSHA256 != a.Digest() || st.BootID != a.BootID || st.Host != a.Host || st.OwnerIncarnation != a.OwnerIncarnation || st.LoopIndex != a.LoopIndex || st.DiskSequence != a.DiskSequence || st.PolicySHA256 != e.Result.ExclusionPolicySHA256 || st.TerminalCheckpoint == nil || st.TerminalCheckpoint.Epoch == 0 || !validDigest(st.TerminalCheckpoint.CheckpointSHA256) || !validDigest(process) || st.WithdrawnProcessRecord != process || !validDigest(st.WithdrawnOriginal) || !validDigest(st.WithdrawnDeleteClaim) || st.LastOperation != "retire:"+st.WithdrawnDeleteID {
		return dirinventory.Generation{}, held
	}
	return dirinventory.Generation{Allocation: a, State: "withdrawn", OriginalSHA256: st.WithdrawnOriginal, DeleteClaim: st.WithdrawnDeleteClaim, DeleteID: st.WithdrawnDeleteID, Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}, nil
}
