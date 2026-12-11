package admission

// AuthorizesLanePeer restricts a birth credential to the exact commissioned
// host and pool, including successors. Native owner authority is independent.
func (a Tier1ActivationSpec) AuthorizesLanePeer(host, pool, peer string) bool {
	if !nonZeroDigest(peer) {
		return false
	}
	for _, b := range a.BirthScopes {
		if b.BirthClientLeaf == peer {
			if b.Scope.Host == host && b.Scope.PoolID == pool {
				return true
			}
		}
	}
	scoped := false
	for _, s := range a.Scopes {
		if s.Host == host && s.PoolID == pool {
			scoped = true
			break
		}
	}
	return scoped && laneOwnerAuthorized(Tier1ActivationRecord{Spec: a}, host, peer)
}

var birthLaneOperations = observationCatalog{table: "tier1_birth_lane_operations", ddl: []string{
	`CREATE TABLE tier1_birth_lane_operations (
 operation_id TEXT PRIMARY KEY NOT NULL CHECK(length(operation_id)=64),
 generation INTEGER NOT NULL CHECK(generation>=1),
 role TEXT NOT NULL CHECK(role='birth'),
 caller_fingerprint TEXT NOT NULL CHECK(length(caller_fingerprint)=64),
 op_kind TEXT NOT NULL CHECK(op_kind IN ('reserve_guarded_dir_lane','release_guarded_dir_lane')),
 request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
 expected_sequence INTEGER NOT NULL CHECK(expected_sequence>=0),
 state TEXT NOT NULL CHECK(state='committed'),
 response_json TEXT NOT NULL,
 response_hash TEXT NOT NULL CHECK(length(response_hash)=64),
 audit_sequence INTEGER NOT NULL REFERENCES audit(sequence),
 created_at TEXT NOT NULL, completed_at TEXT NOT NULL
) STRICT`,
	`CREATE TRIGGER tier1_birth_lane_operations_immutable BEFORE UPDATE ON tier1_birth_lane_operations BEGIN SELECT RAISE(ABORT,'immutable birth operation'); END`,
	`CREATE TRIGGER tier1_birth_lane_operations_permanent BEFORE DELETE ON tier1_birth_lane_operations BEGIN SELECT RAISE(ABORT,'permanent birth operation'); END`,
}}
