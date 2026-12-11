//go:build linux

package tier1writer

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"net/http"
)

const RouteGuardedDirLaneTerminal = "/v1/tier1/dir/lane-terminal"

type GuardedDirLaneTerminalRequest struct {
	Generation uint64 `json:"generation"`
	Allocation string `json:"allocation_sha256"`
}

func (r GuardedDirLaneTerminalRequest) writerGeneration() uint64 { return r.Generation }
func (s *Server) serveDirLaneTerminal(w http.ResponseWriter, r *http.Request, peer string) {
	var in GuardedDirLaneTerminalRequest
	_, pinned := s.dirLaneProvisioners[peer]
	if _, err := decodeStrictJSON(w, r, &in); err != nil || !pinned || !validHexDigest(in.Allocation) {
		writeError(w, 403, "denied", "enrolled provisioner required")
		return
	}
	release, scope, err := s.store.ReleasedDirLane(r.Context(), in.Generation, peer, in.Allocation)
	s.mu.Lock()
	tpl, ok := s.dirLaneTemplates[laneTemplateKey{scope.Host, scope.PoolID}]
	s.mu.Unlock()
	if err != nil || !ok {
		writeError(w, 409, "dir_held", "exact terminal unavailable")
		return
	}
	proof, err := writeranchor.SignGenerationTerminal(release, tpl.CreateSigner)
	if err != nil {
		writeError(w, 409, "dir_held", "exact terminal unavailable")
		return
	}
	writeJSON(w, 200, proof)
}
func (c *Client) ReadDirLaneTerminal(ctx context.Context, in GuardedDirLaneTerminalRequest) (out writeranchor.GenerationTerminal, err error) {
	err = c.doJSON(ctx, http.MethodPost, RouteGuardedDirLaneTerminal, in, &out)
	return
}
