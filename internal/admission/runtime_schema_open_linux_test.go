package admission

import (
	"errors"
	"testing"
)

func TestSQLiteRuntimeSchemaOpenMigrationBoundary(t *testing.T) {
	for _, tc := range []struct {
		old, current int
		required     bool
	}{
		{6, 32, false},
		{31, 32, false},
		{32, 32, false},
		{6, 33, true},
		{32, 33, true},
		{33, 33, false},
		{33, 34, true},
		{34, 34, false},
	} {
		err := sqliteRuntimeSchemaOpen(tc.old, tc.current)
		if tc.required && !errors.Is(err, ErrRuntimeSchemaUpgradeRequired) || !tc.required && err != nil {
			t.Errorf("ordinary open %d->%d: %v; explicit upgrade required=%v", tc.old, tc.current, err, tc.required)
		}
	}
}
