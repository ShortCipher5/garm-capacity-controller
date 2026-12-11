//go:build linux

package dirintake

import (
	"encoding/json"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// GenerationMediationCA retains the original scoped intake CA for exactly
// one physically fenced allocation. Only the isolated intake role can read
// the private record. An existing anchor forbids replacement of a lost CA.
func GenerationMediationCA(directory, allocation string, allowCreate bool) (*MediationCA, error) {
	if !validHex32(allocation) {
		return nil, ErrIntakeConflict
	}
	dir, err := openBrokerDir(directory)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrIntakeConflict
	}
	const file = "mediation-ca.json"
	var record struct {
		Allocation     string `json:"allocation_sha256"`
		Certificate    []byte `json:"certificate"`
		PrivateKey     []byte `json:"private_key"`
		CertificateSHA string `json:"certificate_sha256"`
	}
	raw, err := readBrokerFile(dir, file)
	if errors.Is(err, os.ErrNotExist) && allowCreate {
		record.Allocation = allocation
		record.Certificate, record.PrivateKey, record.CertificateSHA, err = GenerateMediationCA("alloc-"+allocation[:16], 12*time.Hour)
		if err != nil {
			return nil, err
		}
		defer clear(record.PrivateKey)
		if err = writeBrokerRecord(dir, file, record, unix.RENAME_NOREPLACE); err != nil {
			return nil, err
		}
	} else {
		defer clear(raw)
		if err != nil || json.Unmarshal(raw, &record) != nil || record.Allocation != allocation || !validHex32(record.CertificateSHA) {
			return nil, ErrIntakeConflict
		}
		defer clear(record.PrivateKey)
	}
	return LoadMediationCA(record.Certificate, record.PrivateKey, record.CertificateSHA)
}
