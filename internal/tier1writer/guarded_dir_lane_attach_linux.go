//go:build linux

package tier1writer

import (
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
)

// RouteGuardedDirLaneAttach is the runtime replenishment interface (#916): a
// config-pinned lane provisioner attaches the next exact staged allocation
// for an enrolled host without operator per-allocation action. The writer
// still performs every enrollment check itself; the provisioner supplies only
// wire-safe identity deltas and never sees signing material.
const RouteGuardedDirLaneAttach = "/v1/tier1/dir/lane-attach"

// GuardedDirLaneAttachRequest is the wire-safe delta between the writer's
// per-host onboarding template (which holds the non-serializable enrollment
// parts: client identities, pool observer, commissioning policy) and the
// next exact allocation. Allocation-scoped pins ride in Route; endpoints are
// loopback custodian owner/reader addresses with pinned server keys.
type GuardedDirLaneAttachRequest struct {
	MutationHeader
	RequestKey string `json:"request_key"`
	// Route carries the exact staged allocation identity, both public pins
	// and the deployed writer-side policy pins. It must be ValidDeployed.
	Route admission.GuardedDirRoute `json:"route"`
	// LeaseEndpoint and LeaseServerKeySHA256 identify the host custodian
	// lease API the writer already trusts by pinned SPKI.
	LeaseEndpoint        string `json:"lease_endpoint"`
	LeaseServerKeySHA256 string `json:"lease_server_key_sha256"`
	// ReaderEndpoint overrides the template reader endpoint when the host
	// serves reads on a separate loopback address.
	ReaderEndpoint string `json:"reader_endpoint,omitempty"`
	// OwnerEndpoint is the native owner epoch service for this allocation.
	OwnerEndpoint string `json:"owner_endpoint"`
	// SupersedesAllocationSHA256 names the exact original allocation this
	// lane replaces; it must equal the digest of the currently attached lane
	// for the request key (or be empty only when no lane is attached).
	SupersedesAllocationSHA256 string `json:"supersedes_allocation_sha256"`
}

func (r GuardedDirLaneAttachRequest) writerGeneration() uint64 { return r.Generation }

// RegisterDirLaneTemplate registers the writer-side onboarding template for
// one host. The template supplies every non-serializable enrollment part
// (owner/lease mTLS identities, pool observer, commissioning policy, intake
// and continuity clients), so the runtime lane-attach RPC can stay a small
// wire-safe identity delta. Host onboarding remains an operator action; this
// method only records what onboarding already authorized.
func (s *Server) RegisterDirLaneTemplate(host string, tpl GuardedDirWriterEnrollment) error {
	if s == nil || host == "" || tpl.ObservePool == nil || tpl.OwnerTLS == nil || tpl.LaneTLS == nil || tpl.RetainedOnly {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirLaneTemplates == nil {
		s.dirLaneTemplates = make(map[string]GuardedDirWriterEnrollment)
	}
	s.dirLaneTemplates[host] = tpl
	return nil
}

// serveDirLaneAttach handles RouteGuardedDirLaneAttach. The caller peer must
// be a config-pinned provisioner identity; anything else is refused before
// any validation or enrollment runs.
func (s *Server) serveDirLaneAttach(w http.ResponseWriter, r *http.Request, peer string) {
	failed := func() {
		writeError(w, http.StatusConflict, "dir_held", "lane attach refused; retain any existing charge")
	}
	if _, ok := s.dirLaneProvisioners[peer]; !ok {
		failed()
		return
	}
	var in GuardedDirLaneAttachRequest
	if _, err := decodeStrictJSON(w, r, &in); err != nil || in.RequestKey == "" || in.RequestKey != in.Route.Allocation.RequestKey ||
		!in.Route.ValidDeployed() || !in.Route.Allocation.Staged() {
		failed()
		return
	}
	s.mu.Lock()
	tpl, ok := s.dirLaneTemplates[in.Route.Allocation.Host]
	s.mu.Unlock()
	if !ok {
		failed()
		return
	}
	lease, err := dircustody.NewClient(in.LeaseEndpoint, in.LeaseServerKeySHA256, tpl.LaneTLS)
	if err != nil {
		failed()
		return
	}
	readerEndpoint := in.ReaderEndpoint
	if readerEndpoint == "" {
		readerEndpoint = in.LeaseEndpoint
	}
	reader, err := dircustody.NewClient(readerEndpoint, in.LeaseServerKeySHA256, tpl.LaneTLS)
	if err != nil {
		failed()
		return
	}
	entry := tpl
	entry.Route = in.Route
	entry.Lease = lease
	entry.Reader = reader
	if in.OwnerEndpoint != "" {
		entry.OwnerEndpoint = in.OwnerEndpoint
	}
	active, _, err := s.store.LookupTier1Activation(r.Context())
	if err != nil {
		failed()
		return
	}
	entry, _, err = s.validateDirWriterEntry(r.Context(), active, entry)
	if err != nil {
		failed()
		return
	}
	// Exact-original supersede rule: a live lane may only be replaced by the
	// allocation that conclusively succeeds it; a mismatched or unnamed
	// supersede is a conflict that preserves the charge on the original.
	s.mu.Lock()
	if s.guardedDir == nil {
		s.guardedDir = make(map[string]GuardedDirWriterEnrollment)
	}
	existing := s.guardedDir[in.RequestKey]
	if existing.Lease != nil {
		if in.SupersedesAllocationSHA256 == "" || existing.Route.Allocation.Digest() != in.SupersedesAllocationSHA256 {
			s.mu.Unlock()
			failed()
			return
		}
	}
	s.guardedDir[in.RequestKey] = entry
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, MutationReceipt{OperationID: in.OperationID, Generation: in.Generation})
}
