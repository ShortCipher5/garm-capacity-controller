//go:build linux

package nativedomain

import (
	"encoding/hex"
	"os"
	"path/filepath"
)

// ConsumeDirPoolBirth records the one pool-create attempt in the original
// fresh domain directory. The caller owns the confined local transport.
func (d *Domain) ConsumeDirPoolBirth(commitment string) error {
	return d.consumeDirBirth("dir-pool-birth", commitment)
}

// ConsumeDirImageBirth records the sole approved image upload before its
// native side effect. A lost acknowledgement cannot reopen it.
func (d *Domain) ConsumeDirImageBirth(commitment string) error {
	return d.consumeDirBirth("dir-image-birth", commitment)
}

func (d *Domain) consumeDirBirth(marker, commitment string) error {
	raw, err := hex.DecodeString(commitment)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != commitment ||
		d == nil || !d.alive() || !d.samePrivateDirectories() {
		return ErrDomain
	}
	f, err := os.OpenFile(filepath.Join(d.directory, marker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrUnknown
	}
	_, err = f.WriteString(commitment + "\n")
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || syncDir(d.directory) != nil || !d.samePrivateDirectories() {
		return ErrUnknown
	}
	return nil
}

// PrivateDaemon returns the socket and PID of this birth only. It cannot
// turn caller-provided paths or PIDs into an authenticated domain.
func (d *Domain) PrivateDaemon() (string, int, error) {
	if d == nil || !d.alive() || !d.samePrivateDirectories() {
		return "", 0, ErrDomain
	}
	return filepath.Join(d.directory, "incus", "unix.socket"), d.pid, nil
}
