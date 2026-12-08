//go:build linux

package tier1writer

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

const (
	RouteGuardedDirGrant    = "/v1/tier1/dir/grant"
	RouteGuardedDirAdmit    = "/v1/tier1/dir/admit"
	RouteGuardedDirRecord   = "/v1/tier1/dir/record"
	RouteGuardedDirRetained = "/v1/tier1/dir/retained-delete"
	RouteGuardedDirRelease  = "/v1/tier1/dir/release"
)

type GuardedDirWriterEnrollment struct {
	Route       admission.GuardedDirRoute
	Lease       *dircustody.Client
	Reader      *dircustody.Client
	ObservePool func(context.Context, admission.StockProviderAuthority) (stockidentity.Observation, error)
}

type GuardedDirGrantRequest struct {
	MutationHeader
	Batch        admission.BrokerGrantBatch `json:"batch"`
	RequestKey   string                     `json:"request_key"`
	LeaseRequest dircustody.LeaseRequest    `json:"lease_request"`
}

type GuardedDirAdmitRequest struct {
	StockAdmitRequest
	LeaseRequest dircustody.LeaseRequest `json:"lease_request"`
}

type GuardedDirRecordRequest struct {
	MutationHeader
	RequestKey string                              `json:"request_key"`
	Report     admission.GuardedDirLifecycleReport `json:"report"`
}

type GuardedDirRetainedDeleteRequest struct {
	Generation uint64 `json:"generation"`
	RequestKey string `json:"request_key"`
}

type GuardedDirReleaseRequest struct {
	MutationHeader
	Original   dircustody.RetainedReceiptRequest `json:"original"`
	OwnerProof json.RawMessage                   `json:"owner_proof"`
}

type GuardedDirReleaseResponse struct {
	MutationReceipt
	Release admission.Release `json:"release"`
}

// AttachGuardedDirWriter is called only by explicit writer configuration. It
// preregisters exact allocations without opening a second writable ledger.
func (s *Server) AttachGuardedDirWriter(entries []GuardedDirWriterEnrollment) error {
	if s == nil || len(entries) == 0 || len(entries) > 512 {
		return ErrUnavailable
	}
	scopes := make(map[string]GuardedDirWriterEnrollment, len(entries))
	for _, entry := range entries {
		key := entry.Route.Allocation.RequestKey
		if !entry.Route.Valid() || entry.Lease == nil || entry.Reader == nil || entry.ObservePool == nil || scopes[key].Lease != nil {
			return ErrUnavailable
		}
		scopes[key] = entry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guardedDir != nil {
		return ErrConflict
	}
	s.guardedDir = scopes
	return nil
}

func (s *Server) dirEntry(key string) GuardedDirWriterEnrollment {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.guardedDir[key]
}

func (s *Server) dirPool(pool string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.guardedDir {
		if entry.Route.Allocation.GARMPoolID == pool {
			return true
		}
	}
	return false
}

func (s *Server) serveGuardedDir(w http.ResponseWriter, r *http.Request, role admission.Tier1WriterRole, peer string) bool {
	expected := admission.Tier1RoleOwner
	switch r.URL.Path {
	case RouteGuardedDirRecord, RouteGuardedDirRelease, RouteGuardedDirRetained:
	case RouteGuardedDirGrant:
		expected = admission.Tier1RoleAllocator
	case RouteGuardedDirAdmit:
		expected = admission.Tier1RoleGateway
	default:
		return false
	}
	if r.Method != http.MethodPost || role != expected {
		writeError(w, http.StatusForbidden, "role_forbidden", "guarded dir role required")
		return true
	}
	env := func(h MutationHeader, body any) admission.Tier1WriterEnvelope {
		digest, _ := CanonicalRequestDigest(r.URL.Path, body)
		return admission.Tier1WriterEnvelope{OperationID: h.OperationID, Generation: h.Generation, Role: role,
			CallerFingerprint: peer, RequestDigest: digest}
	}
	good := func(h MutationHeader, replay bool, seq int64) MutationReceipt {
		return MutationReceipt{OperationID: h.OperationID, Generation: h.Generation, Replayed: replay, AuditSequence: seq}
	}
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "guarded dir authority or exact original unavailable; retain any existing charge")
	}
	ctx := r.Context()
	switch r.URL.Path {
	case RouteGuardedDirGrant:
		var in GuardedDirGrantRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil || in.LeaseRequest.PreStart != nil || len(in.Batch.Grants) != 1 {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil {
			failed()
			return true
		}
		ownership, err := lane.ObservePool(ctx, in.Batch.Grants[0].Authority)
		if err != nil {
			failed()
			return true
		}
		lease, headroom, err := dirPlacementWitness(ctx, lane, in.LeaseRequest)
		if err != nil {
			failed()
			return true
		}
		operation := env(in.MutationHeader, []any{in.Batch, lane.Route.Allocation.Digest()})
		grant, replay, seq, err := s.store.ActiveIssueGuardedDirGrant(ctx, operation, in.Batch, lane.Route, lease, headroom, ownership)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, IssueGrantsResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Grants: []admission.BrokerGrant{grant}})
	case RouteGuardedDirAdmit:
		var in GuardedDirAdmitRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil || in.LeaseRequest.PreStart != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.Placement.Key)
		if lane.Lease == nil {
			failed()
			return true
		}
		lease, headroom, err := dirPlacementWitness(ctx, lane, in.LeaseRequest)
		if err != nil {
			failed()
			return true
		}
		// The challenge rotates on retry. The operation digest covers the
		// stock placement and exact immutable enrolled allocation.
		operation := env(in.MutationHeader, []any{in.StockAdmitRequest, lane.Route.Allocation.Digest()})
		plan, replay, seq, err := s.store.ActiveAdmitGuardedDirStockPlacement(ctx, operation, in.Placement, in.Authority, in.CommandDigest, lane.Route, lease, headroom,
			s.readPlacementPressure(ctx, in.OperationID, in.Authority)...)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, StockAdmitResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Plan: plan})
	case RouteGuardedDirRecord:
		var in GuardedDirRecordRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Lease == nil {
			failed()
			return true
		}
		replay, seq, err := s.store.ActiveRecordGuardedDirLifecycle(ctx, env(in.MutationHeader, in), lane.Route, in.Report)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, good(in.MutationHeader, replay, seq))
	case RouteGuardedDirRetained:
		var in GuardedDirRetainedDeleteRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.RequestKey)
		if lane.Reader == nil {
			failed()
			return true
		}
		result, err := s.store.ReadActiveGuardedDirDelete(ctx, lane.Route, in.Generation, peer)
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, result)
	case RouteGuardedDirRelease:
		var in GuardedDirReleaseRequest
		if _, err := decodeStrictJSON(w, r, &in); err != nil {
			failed()
			return true
		}
		lane := s.dirEntry(in.Original.Original.PreStart.Allocation.RequestKey)
		if lane.Lease == nil || in.Original.Original.PreStart.Allocation != lane.Route.Allocation {
			failed()
			return true
		}
		head, err := lane.Reader.Checkpoint(ctx, in.Original)
		if err != nil {
			failed()
			return true
		}
		storage, err := lane.Reader.Receipt(ctx, in.Original)
		if err != nil {
			failed()
			return true
		}
		current, err := lane.Reader.Checkpoint(ctx, in.Original)
		raw, encodeErr := json.Marshal(storage)
		if err != nil || encodeErr != nil || head != current {
			failed()
			return true
		}
		release, replay, seq, err := s.store.ActiveReleaseGuardedDir(ctx, env(in.MutationHeader, in), lane.Route,
			admission.GuardedDirReleaseEvidence{Challenge: in.Original.Challenge, Owner: in.OwnerProof, Storage: raw, Current: current})
		if err != nil {
			failed()
			return true
		}
		writeJSON(w, http.StatusOK, GuardedDirReleaseResponse{MutationReceipt: good(in.MutationHeader, replay, seq), Release: release})
	}
	return true
}

func (c *Client) AdmitGuardedDir(ctx context.Context, request GuardedDirAdmitRequest) (StockAdmitResponse, error) {
	var out StockAdmitResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirAdmit, request, &out)
	return out, err
}

func (c *Client) RecordGuardedDir(ctx context.Context, request GuardedDirRecordRequest) (MutationReceipt, error) {
	var out MutationReceipt
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRecord, request, &out)
	return out, err
}

func (c *Client) ReleaseGuardedDir(ctx context.Context, request GuardedDirReleaseRequest) (GuardedDirReleaseResponse, error) {
	var out GuardedDirReleaseResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRelease, request, &out)
	return out, err
}

func dirPlacementWitness(ctx context.Context, lane GuardedDirWriterEnrollment, in dircustody.LeaseRequest) (nativeidentity.DirCustodyLease, nativeidentity.DirHeadroomEvidence, error) {
	reply, err := lane.Lease.Lease(ctx, in)
	if err != nil {
		return nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, err
	}
	key, _ := hex.DecodeString(lane.Route.StorageKey)
	now := time.Now()
	leaseRaw, _ := json.Marshal(reply.Lease)
	headroomRaw, _ := json.Marshal(reply.Headroom)
	lease, le := nativeidentity.VerifyDirCustodyLease(leaseRaw, key, in.Challenge, now)
	headroom, he := nativeidentity.VerifyDirHeadroom(headroomRaw, key, in.Challenge, now)
	if le != nil || he != nil {
		return nativeidentity.DirCustodyLease{}, nativeidentity.DirHeadroomEvidence{}, ErrConflict
	}
	return lease, headroom, nil
}

func (c *Client) IssueGuardedDirGrant(ctx context.Context, request GuardedDirGrantRequest) (IssueGrantsResponse, error) {
	var out IssueGrantsResponse
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirGrant, request, &out)
	return out, err
}

func (c *Client) ReadGuardedDirRetainedDelete(ctx context.Context, request GuardedDirRetainedDeleteRequest) (admission.DirDeleteRecord, error) {
	var out admission.DirDeleteRecord
	err := c.doJSON(ctx, http.MethodPost, RouteGuardedDirRetained, request, &out)
	return out, err
}

// CompleteGuardedDirRetirement bridges an observed terminal owner result to
// the independent storage custodian and exact canonical release. An
// ambiguous storage response is resolved only through the writer's retained
// checkpoint and proof path. The native owner must never retry DELETE here.
func (c *Client) CompleteGuardedDirRetirement(ctx context.Context, custody *dircustody.Client, generation uint64,
	original nativeidentity.DirIncarnation, terminal nativeapi.DirProcessTerminal, challenge string,
	signer ed25519.PrivateKey, exclusion json.RawMessage) (GuardedDirReleaseResponse, error) {
	var none GuardedDirReleaseResponse
	if custody == nil || !original.Valid() {
		return none, ErrConflict
	}
	retained, err := terminal.Retain(signer)
	if err != nil {
		return none, err
	}
	proof, err := terminal.Attest(challenge, signer)
	if err != nil || retained.Statement.OriginalSHA256 != original.Digest() {
		return none, ErrConflict
	}
	ownerRaw, err := json.Marshal(proof)
	retainedRaw, retainedErr := json.Marshal(retained)
	if err != nil || retainedErr != nil {
		return none, ErrConflict
	}
	s := proof.Statement
	requestKey := original.PreStart.Allocation.RequestKey
	recorded := GuardedDirRecordRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-terminal", requestKey+"\x00"+challenge), Generation: generation},
		RequestKey: requestKey, Report: admission.GuardedDirLifecycleReport{Challenge: challenge, OwnerProof: ownerRaw,
			Delete: &admission.DirDeleteRecord{Claim: s.DeleteClaim, Operation: s.DeleteOperation, ProcessRecord: s.TerminalRecord, RetainedProcess: retainedRaw}}}
	if _, err := c.RecordGuardedDir(ctx, recorded); err != nil {
		return none, err
	}
	if len(exclusion) > 0 {
		// A missing acknowledgement is not an invitation to retry physical
		// retirement. The next call is the independent release lookup.
		_ = custody.Retire(ctx, dircustody.RetireRequest{Original: original, Challenge: challenge,
			DeleteClaim: s.DeleteClaim, DeleteID: s.DeleteOperation, Process: ownerRaw, Exclusion: exclusion})
	}
	return c.ReleaseGuardedDir(ctx, GuardedDirReleaseRequest{MutationHeader: MutationHeader{
		OperationID: DeterministicOperationID("dir-owner-release", requestKey+"\x00"+challenge), Generation: generation},
		Original:   dircustody.RetainedReceiptRequest{Original: original, Challenge: challenge, DeleteClaim: s.DeleteClaim, DeleteID: s.DeleteOperation},
		OwnerProof: ownerRaw})
}
