package incusapi

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// ConnectedEnrollmentFacts are a bounded historical snapshot of one pinned
// readonly connector, not hardware attestation, server-side RBAC evidence,
// admission authority, or measured allocatable storage.
type ConnectedEnrollmentCapability struct {
	ConnectorRole  string `json:"connector_role"`
	StoragePool    string `json:"storage_pool"`
	StorageDriver  string `json:"storage_driver"`
	CPUMillisTotal int64  `json:"cpu_millis_total"`
	RAMMiBTotal    int64  `json:"ram_mib_total"`
	PoolMiBTotal   int64  `json:"pool_mib_total"`
	PoolMiBUsed    int64  `json:"pool_mib_used"`
}
type ConnectedEnrollmentFacts struct {
	Identity PhysicalServerIdentity
	ConnectedEnrollmentCapability
	ObservedAt time.Time
}

// ConnectedEnrollmentProof can only be minted by an authenticated Incus
// client. A browser can't produce this value by sending reported facts.
type ConnectedEnrollmentProof struct {
	origin         DiscoveryOriginProof
	reviewRevision string
	facts          ConnectedEnrollmentFacts
}

func (c *Client) connectedEnrollmentReadRoute(method, path string, query url.Values) bool {
	if c.storagePool == "" || method != http.MethodGet || len(query) != 0 {
		return false
	}
	pool := "/1.0/storage-pools/" + c.storagePool
	return path == pool || path == pool+"/resources" || path == "/1.0/projects/"+c.project
}

func (p ConnectedEnrollmentProof) Facts(requestID, reviewRevision, profile string, revision int64) (ConnectedEnrollmentFacts, bool) {
	identity, _, finished, ok := p.origin.Facts(requestID, profile, revision)
	return p.facts, ok && fingerprint(reviewRevision) && reviewRevision == p.reviewRevision &&
		identity == p.facts.Identity && finished.Equal(p.facts.ObservedAt)
}

// ObserveConnectedEnrollment brackets the exact configured pool and host reads
// with the same authenticated daemon, project and operator-approved credential.
// The existing observer defense allows only GET, including these exact two
// deployment-owned pool paths and the exact project, not arbitrary targets or mutation verbs.
func (c *Client) ObserveConnectedEnrollment(ctx context.Context, requestID, reviewRevision, profile string, revision int64) (ConnectedEnrollmentProof, error) {
	if c == nil || ctx == nil || !c.observer || !name(c.storagePool) || !fingerprint(reviewRevision) {
		return ConnectedEnrollmentProof{}, ErrUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	bracket, identity, err := c.BeginDiscoveryOrigin(ctx, requestID, profile, revision)
	if err != nil {
		return ConnectedEnrollmentProof{}, err
	}
	capability, err := c.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		return ConnectedEnrollmentProof{}, err
	}
	proof, err := bracket.Finish()
	if err != nil {
		return ConnectedEnrollmentProof{}, err
	}
	return ConnectedEnrollmentProof{origin: proof, reviewRevision: reviewRevision, facts: ConnectedEnrollmentFacts{
		Identity: identity, ConnectedEnrollmentCapability: capability, ObservedAt: proof.finished.UTC(),
	}}, nil
}

// ReadConnectedReviewCapability returns only sanitized facts for the exact
// connection already authenticated by this discovery bracket. The caller must
// successfully finish that same bracket before persisting these review facts.
func (c *Client) ReadConnectedReviewCapability(ctx context.Context, bracket DiscoveryOriginBracket) (ConnectedEnrollmentCapability, error) {
	state := bracket.state
	if c == nil || ctx == nil || !c.observer || !name(c.storagePool) || state == nil || state.source != c || state.used.Load() || state.ctx.Err() != nil || !time.Now().Before(state.expires) {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	identity := state.identity
	ctx, cancel := context.WithDeadline(ctx, state.expires)
	defer cancel()
	stop := context.AfterFunc(state.ctx, cancel)
	defer stop()
	project, err := c.request(ctx, http.MethodGet, "/1.0/projects/"+c.project, nil, nil)
	if err != nil || project.kind != "sync" || project.serverKeyFingerprint != identity.ServerKeyFingerprint() {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	projectFields, err := object(project.metadata)
	if err != nil {
		return ConnectedEnrollmentCapability{}, err
	}
	projectName, err := field[string](projectFields, "name")
	if err != nil || projectName != c.project {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	totals, err := c.HostTotals(ctx)
	if err != nil {
		return ConnectedEnrollmentCapability{}, err
	}
	poolPath := "/1.0/storage-pools/" + c.storagePool
	pool, err := c.request(ctx, http.MethodGet, poolPath, nil, nil)
	if err != nil || pool.kind != "sync" || pool.serverKeyFingerprint != identity.ServerKeyFingerprint() {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	fields, err := object(pool.metadata)
	if err != nil {
		return ConnectedEnrollmentCapability{}, err
	}
	actual, err := field[string](fields, "name")
	if err != nil || actual != c.storagePool {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	driver, err := field[string](fields, "driver")
	if err != nil || (driver != "dir" && driver != "zfs") {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	status, err := field[string](fields, "status")
	if err != nil || status != "Created" {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	resources, err := c.request(ctx, http.MethodGet, poolPath+"/resources", nil, nil)
	if err != nil || resources.kind != "sync" || resources.serverKeyFingerprint != identity.ServerKeyFingerprint() {
		return ConnectedEnrollmentCapability{}, ErrUnsupported
	}
	resourceFields, err := object(resources.metadata)
	if err != nil {
		return ConnectedEnrollmentCapability{}, err
	}
	space, err := object(resourceFields["space"])
	if err != nil {
		return ConnectedEnrollmentCapability{}, err
	}
	total, err := field[int64](space, "total")
	if err != nil || bytesToMiB(total) == 0 {
		return ConnectedEnrollmentCapability{}, ErrResponse
	}
	// Incus omits the used counter exactly when zero. Explicit malformed,
	// negative, or out-of-range values never count as zero.
	var used int64
	if _, present := space["used"]; present {
		used, err = field[int64](space, "used")
		if err != nil || used < 0 || used > total {
			return ConnectedEnrollmentCapability{}, ErrResponse
		}
	}
	if totals.CPUMillisTotal <= 0 || totals.RAMMiBTotal <= 0 {
		return ConnectedEnrollmentCapability{}, ErrResponse
	}

	const mib = 1 << 20
	usedMiB := used / mib
	if used%mib != 0 {
		usedMiB++
	}
	return ConnectedEnrollmentCapability{ConnectorRole: "stock-observer", StoragePool: actual, StorageDriver: driver, CPUMillisTotal: totals.CPUMillisTotal,
		RAMMiBTotal: totals.RAMMiBTotal, PoolMiBTotal: bytesToMiB(total), PoolMiBUsed: usedMiB}, nil
}
