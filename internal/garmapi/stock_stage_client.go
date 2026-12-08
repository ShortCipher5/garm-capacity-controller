package garmapi

// NewStockPoolStageClient creates a capability for one stock disabled-pool
// POST specification on one exact repository. General settings writes, native
// pool creation, and stock registration-proof reads remain disabled even if
// this object is accidentally passed to a broader interface. The caller still
// owns durable intent, commission, proof freshness and review.
func NewStockPoolStageClient(config ManagementConfig, spec DisabledPoolSpec) (*ManagementClient, error) {
	if config.AllowWrites || config.AllowStockDisabledPoolCreation || config.AllowDisabledPoolCreation ||
		config.ExperimentalConditionalSettings || len(config.PoolIDs) != 0 || len(config.RepositoryIDs) != 1 ||
		len(config.Providers) != 1 || config.Providers[0] != spec.ProviderName || spec.TemplateID == 0 {
		return nil, ErrManagementUnsafe
	}
	fingerprint := DisabledPoolSpecFingerprint(spec)
	if fingerprint == "" {
		return nil, ErrManagementUnsafe
	}
	client, err := NewManagement(config)
	if err != nil {
		return nil, err
	}
	client.stockStageSpecFingerprint = fingerprint
	return client, nil
}
