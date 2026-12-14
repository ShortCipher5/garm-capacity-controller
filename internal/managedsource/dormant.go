package managedsource

import "encoding/json"

// DormantScope describes the exact fixed supervisor scope only after a
// complete unfiltered empty stock instance read, never as a raw inventory.
type DormantScope struct {
	Pools        []string `json:"pools"`
	Providers    []string `json:"providers"`
	Repositories []string `json:"repositories"`
}

type DormantStock022 struct {
	ExecutableSHA256 string            `json:"stock_garm_v0_2_2_sha256"`
	Scope            DormantScope      `json:"scope"`
	Pools            []json.RawMessage `json:"disabled_pool_readbacks"`
}
