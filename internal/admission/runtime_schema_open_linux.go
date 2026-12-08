package admission

import "errors"

// Preserve the historically supported unattended runtime migrations through
// v32 without implicitly authorizing the next one. This is a boundary, not a
// reservation for any future schema number.
const sqliteLastAutomaticRuntimeMigration = 32

// ErrRuntimeSchemaUpgradeRequired means an existing owned runtime ledger was
// not migrated or opened for service. A migration needs a separately reviewed
// offline operator procedure; do not point an older service at newer data.
var ErrRuntimeSchemaUpgradeRequired = errors.New("an explicit offline runtime ledger schema upgrade is required")

// sqliteRuntimeSchemaOpen checks whether ordinary runtime open can proceed.
// An already current ledger never needs a migration. This does not implement
// mixed-schema service, authorize an upgrade, or certify a storage fence.
func sqliteRuntimeSchemaOpen(observed, current int) error {
	if observed < current && current > sqliteLastAutomaticRuntimeMigration {
		return ErrRuntimeSchemaUpgradeRequired
	}
	return nil
}
