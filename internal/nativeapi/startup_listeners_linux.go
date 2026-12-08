//go:build linux

package nativeapi

// protectedStartupListenersEmpty checks only the authenticated, complete
// Incus 6.0.4 root response used to accept a newly started protected capsule.
// It observes configuration, not kernel listener absence, continued policy
// immutability, or exclusion of another writer.
func protectedStartupListenersEmpty(raw []byte) bool {
	envelope, err := object(raw)
	if err != nil {
		return false
	}
	metadata, err := object(envelope["metadata"])
	if err != nil {
		return false
	}
	method, err := field[string](metadata, "auth_user_method")
	if err != nil || method != "unix" {
		return false
	}
	environment, err := object(metadata["environment"])
	if err != nil {
		return false
	}
	clustered, err := field[bool](environment, "server_clustered")
	if err != nil || clustered {
		return false
	}
	addresses, err := field[[]string](environment, "addresses")
	if err != nil || len(addresses) != 0 {
		return false
	}
	config, err := object(metadata["config"])
	if err != nil {
		return false
	}
	for _, key := range [...]string{"core.https_address", "cluster.https_address", "core.debug_address", "core.metrics_address", "core.storage_buckets_address"} {
		if _, present := config[key]; present {
			value, err := field[string](config, key)
			if err != nil || value != "" {
				return false
			}
		}
	}
	return true
}
