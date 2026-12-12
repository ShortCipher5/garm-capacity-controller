package admission

import "encoding/json"

// DirLaneIdentity preserves the serialized journal key used by the original
// provisioner. Empty pool is reserved for legacy host-scoped journals.
type DirLaneIdentity struct {
	Controller string `json:"controller"`
	GroupID    string `json:"group_id"`
	Host       string `json:"host"`
	Epoch      uint64 `json:"epoch"`
	Pool       string `json:"pool,omitempty"`
}

func (k DirLaneIdentity) Digest() string {
	raw, _ := json.Marshal(k)
	return evidenceDigest(append([]byte("garm-dir-lane/v1\x00"), raw...))
}

func (k DirLaneIdentity) AllocationID() string {
	return evidenceDigest([]byte("garm-dir-lane-allocation/v1\x00" + k.Digest()))
}

func (r DirLaneReservation) matchesConcurrentIdentity(wait bool) bool {
	k := DirLaneIdentity{Controller: r.Controller, GroupID: r.GroupID, Host: r.Host, Pool: r.Pool, Epoch: r.Epoch}
	key := k.AllocationID()
	if wait {
		key = DirLaneWaitKey(key, r.RepositoryNumericID, r.WorkflowJobID)
	}
	return r.LaneID == k.Digest() && r.RequestKey == key
}
