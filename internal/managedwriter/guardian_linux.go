package managedwriter

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedprojection"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/google/uuid"
)

// GuardianStockReader is one host leaf's immutable stock read boundary. The
// root command separately validates the pinned cert and distinct role keys.
type GuardianStockReader struct {
	Leaf string `json:"client_leaf"`
	managedprojection.PoolPin
}

var guardianProvider = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func guardianUUID(s string) bool {
	v, e := uuid.Parse(s)
	return e == nil && v != uuid.Nil && v.String() == s
}

func guardianPins(o Options, primary [32]byte, providers, pools, repos map[string]bool) (map[[32]byte]GuardianStockReader, error) {
	if len(o.GuardianStockReaders) == 0 {
		return nil, nil
	}
	if len(o.GuardianStockReaders) != 2 || len(pools) != 2 || len(repos) != 2 || o.AdditionalScopesFile != "" || o.SiteAssignments || o.SiteCollectorLeaf != "" {
		return nil, managedgarm.ErrBoundary
	}
	pins := make(map[[32]byte]GuardianStockReader, 2)
	seenPools, seenRepos := map[string]bool{}, map[string]bool{}
	for _, p := range o.GuardianStockReaders {
		raw, err := hex.DecodeString(p.Leaf)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != p.Leaf || !guardianUUID(p.Pool) || !guardianUUID(p.Repository) || !guardianProvider.MatchString(p.Provider) || !providers[p.Provider] || !pools[p.Pool] || !repos[p.Repository] || seenPools[p.Pool] || seenRepos[p.Repository] {
			return nil, managedgarm.ErrBoundary
		}
		k := [32]byte(raw)
		if k == primary || k == ([32]byte{}) || pins[k].Leaf != "" {
			return nil, managedgarm.ErrBoundary
		}
		pins[k] = p
		seenPools[p.Pool], seenRepos[p.Repository] = true, true
	}
	return pins, nil
}

func (h *Handler) serveGuardian(w http.ResponseWriter, r *http.Request, p GuardianStockReader, fail func(int)) {
	path := "/api/v1/pools/" + p.Pool
	instances := r.URL.Path == "/api/v1/instances"
	if r.Method != http.MethodGet || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || (!instances && r.URL.Path != path) {
		fail(http.StatusForbidden)
		return
	}
	if h.session == nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	readPool := func() (stockidentity.Facts, error) {
		raw, e := h.session.ReadCollection(ctx, path)
		if e != nil {
			return stockidentity.Facts{}, e
		}
		f, e := stockidentity.ParseFacts(raw)
		if e != nil || f.Pool != p.Pool || f.Repository != p.Repository || f.Provider != p.Provider {
			return stockidentity.Facts{}, managedgarm.ErrBoundary
		}
		return f, nil
	}
	facts, e := readPool()
	if e != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	var out []byte
	if instances {
		raw, e := h.session.ReadGuardianInstances(ctx)
		if e != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
		out, e = managedprojection.GuardianInstances(raw, p.PoolPin)
		after, err := readPool()
		if e != nil || err != nil || after != facts {
			fail(http.StatusServiceUnavailable)
			return
		}
	} else {
		out, e = json.Marshal(map[string]string{"id": facts.Pool, "repo_id": facts.Repository, "provider_name": facts.Provider, "flavor": facts.Flavor, "image": facts.Image, "os_type": facts.OSType, "os_arch": facts.OSArch})
		if e != nil {
			fail(http.StatusServiceUnavailable)
			return
		}
	}
	h.sourceHeaders(w)
	w.Write(out)
}
