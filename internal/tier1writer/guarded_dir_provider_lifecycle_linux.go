//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	common "github.com/cloudbase/garm-provider-common/params"
)

func (s *Server) originalDirOwner(ctx context.Context, original nativeidentity.DirIncarnation) (GuardedDirWriterEnrollment, GuardedDirProviderOwner, nativeidentity.OwnerEpochObservation, error) {
	a := original.PreStart.Allocation
	lane := s.dirEntry(a.RequestKey)
	owner := lane.OriginalOwner
	if lane.Provider != nil {
		owner = lane.Provider.Owner
	}
	if !original.Valid() || lane.Route.Allocation != a || owner == nil {
		return lane, nil, nativeidentity.OwnerEpochObservation{}, ErrUnavailable
	}
	observed, err := nativeidentity.ObserveOwnerEpoch(ctx, lane.owner)
	if err != nil || !lane.Route.MatchesOwnerEpoch(observed) {
		return lane, nil, nativeidentity.OwnerEpochObservation{}, ErrUnavailable
	}
	return lane, owner, observed, nil
}

func (s *Server) observeGuardedDirProvider(ctx context.Context, original admission.GuardedDirProviderOriginal) (common.ProviderInstance, error) {
	if original.Release != nil {
		return common.ProviderInstance{}, gateway.ErrNotFound
	}
	if original.DeleteRecorded || original.Handle == "" {
		return common.ProviderInstance{}, ErrUnavailable
	}
	_, owner, _, err := s.originalDirOwner(ctx, original.Original)
	observer, ok := owner.(guardedDirOriginalObserver)
	if err != nil || !ok || observer.Observe(ctx, original.Original) != nil {
		return common.ProviderInstance{}, ErrUnavailable
	}
	return common.ProviderInstance{ProviderID: original.Handle, Name: original.Original.PreStart.NativeName,
		OSType: common.Linux, OSArch: common.OSArch(original.Architecture), Status: common.InstanceRunning}, nil
}

func (s *Server) serveGuardedDirProviderRecover(w http.ResponseWriter, r *http.Request, peer string, generation uint64,
	subject admission.Tier1GatewayCreateIdentity) {
	ctx := r.Context()
	hold := func() {
		state, err := s.store.ReadGuardedDirProviderCreate(ctx, generation, peer, subject)
		if err == nil && state == admission.GuardedDirProviderCreateStopped {
			writeError(w, http.StatusConflict, "dir_original_stopped", "exact dir CREATE is retained stopped; preserve the charge pending owner lifecycle verification")
			return
		}
		writeError(w, http.StatusConflict, "dir_held", "exact dir runner outcome remains unavailable; retain any existing charge")
	}
	original, err := s.store.ReadGuardedDirProviderOriginal(ctx, subject.Authority, "", &subject)
	if err != nil || original.Release != nil || original.DeleteRecorded {
		hold()
		return
	}
	lane, owner, epoch, err := s.originalDirOwner(ctx, original.Original)
	observer, ok := owner.(guardedDirOriginalObserver)
	if err != nil || !ok || observer.Observe(ctx, original.Original) != nil {
		hold()
		return
	}
	if original.Handle == "" {
		env := admission.Tier1WriterEnvelope{OperationID: admission.Tier1GatewayCreateOperationID(subject.Authority, subject.RunnerName),
			Generation: generation, Role: admission.Tier1RoleGateway, CallerFingerprint: peer}
		handle, _, err := s.store.PublishGuardedDirProviderStart(ctx, env, lane.Route, subject, original.Original, epoch)
		if err != nil {
			hold()
			return
		}
		original.Handle = handle
	}
	writeJSON(w, http.StatusOK, GatewayRecoverResponse{Generation: generation, Handle: original.Handle,
		Dir: &GatewayDirRecoverIdentity{Authority: subject.Authority, NativeName: subject.RunnerName}})
}

func (s *Server) serveGuardedDirProviderGet(w http.ResponseWriter, r *http.Request, req GatewayGetRequest) {
	original, err := s.store.ReadGuardedDirProviderOriginal(r.Context(), req.Authority, req.Handle, nil)
	if err == nil {
		var instance common.ProviderInstance
		instance, err = s.observeGuardedDirProvider(r.Context(), original)
		if err == nil {
			writeJSON(w, http.StatusOK, instance)
			return
		}
	}
	if errors.Is(err, gateway.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "original dir allocation released")
		return
	}
	writeError(w, http.StatusServiceUnavailable, "get_unavailable", "exact original dir runner unavailable")
}

func (s *Server) serveGuardedDirProviderList(w http.ResponseWriter, r *http.Request, req GatewayListRequest) {
	ctx := r.Context()
	handles, err := s.store.ListGuardedDirProviderHandles(ctx, req.Authority)
	list := make([]common.ProviderInstance, 0, len(handles))
	if err == nil {
		for _, handle := range handles {
			var original admission.GuardedDirProviderOriginal
			original, err = s.store.ReadGuardedDirProviderOriginal(ctx, req.Authority, handle, nil)
			if err != nil {
				break
			}
			var inst common.ProviderInstance
			inst, err = s.observeGuardedDirProvider(ctx, original)
			if errors.Is(err, gateway.ErrNotFound) {
				err = nil
				continue
			}
			if err != nil {
				break
			}
			list = append(list, inst)
		}
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "list_unavailable", "complete original dir inventory unavailable")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) serveGuardedDirProviderDelete(w http.ResponseWriter, r *http.Request, req GatewayDeleteRequest) {
	ctx := r.Context()
	hold := func(reason gateway.NativeStockBlockedReason) {
		writeJSON(w, http.StatusConflict, GatewayDeleteResponse{MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation},
			BlockedReason: reason, OperatorAction: reason.OperatorAction()})
	}
	original, err := s.store.ReadGuardedDirProviderOriginal(ctx, req.Authority, req.Handle, nil)
	if err != nil {
		hold(gateway.NativeStockBlockedNameFallback)
		return
	}
	if original.Release == nil {
		_, owner, _, err := s.originalDirOwner(ctx, original.Original)
		if err != nil {
			if original.DeleteRecorded {
				hold(gateway.NativeStockBlockedDirRetirement)
			} else {
				hold(gateway.NativeStockBlockedOwnerFence)
			}
			return
		}
		retirer, ok := owner.(guardedDirOriginalRetirer)
		if ok {
			// This notification is not a receipt. Read canonical release even
			// if the original owner disconnected after committing it.
			_ = retirer.Retire(ctx, req.Generation, original.Original)
		}
		original, err = s.store.ReadGuardedDirProviderOriginal(ctx, req.Authority, req.Handle, nil)
		if err != nil || original.Release == nil {
			reason := gateway.NativeStockBlockedDirIntake
			if original.DeleteRecorded {
				reason = gateway.NativeStockBlockedDirRetirement
			}
			hold(reason)
			return
		}
	}
	release := original.Release
	writeJSON(w, http.StatusOK, GatewayDeleteResponse{MutationReceipt: MutationReceipt{OperationID: req.OperationID, Generation: req.Generation},
		Receipt: gateway.DeletionReceipt{Outcome: gateway.DeletionReleased, Request: release.Request, ReleasedAt: release.ReleasedAt}})
}
