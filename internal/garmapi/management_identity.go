package garmapi

import (
	"crypto/sha256"
	"encoding/hex"
)

// ManagementIdentity binds a durable journal to the trusted API destination,
// never to a bearer token. Credential rotation preserves write history. Endpoint
// changes require operator recovery, not silently starting with an empty journal.
func (m *ManagementClient) ManagementIdentity() string {
	if m.managedSource != nil {
		return m.managedSource.Identity()
	}
	if m.managedIdentity != "" {
		return m.managedIdentity
	}
	return managementIdentityForBase(m.base)
}

// ManagementIdentity describes the configured conditional API destination, not
// its protocol or authority. Plans must pin an installed build separately.
func (m *ConditionalManagementClient) ManagementIdentity() string {
	return managementIdentityForBase(m.base)
}

func managementIdentityForBase(base string) string {
	hash := sha256.Sum256([]byte("garm-v0.2.1-management\x00" + base))
	return hex.EncodeToString(hash[:])
}
