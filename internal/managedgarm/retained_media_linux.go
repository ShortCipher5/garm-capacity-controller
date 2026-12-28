//go:build linux

package managedgarm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// VerifyRetainedMedia reads only original commissioning files and stats the
// mutable DB. It cannot qualify a successor, open SQLite or resume a transition.
func VerifyRetainedMedia(admin, role, intentSHA string, device, intentInode, dbInode uint64, baseInodes [3]uint64) error {
	files, err := openBootstrapFiles(admin, 0)
	if err != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	const name = "initial-provider-transition-intent.json"
	info, err := files.root.Lstat(name)
	if err != nil || !files.private(info, false) {
		return ErrBoundary
	}
	st := info.Sys().(*syscall.Stat_t)
	raw, err := securefiles.Read(filepath.Join(admin, name), 16384)
	if err != nil || uint64(st.Dev) != device || st.Ino != intentInode {
		return ErrBoundary
	}
	r, err := retainedIntent(raw, admin, intentSHA)
	if err != nil {
		return ErrBoundary
	}
	parent := filepath.Dir(admin)
	base := filepath.Join(parent, initialStageName)
	var sealed map[string]sealedFileIdentity
	switch role {
	case "sealed-c":
		// Held before the config exchange, with the original v1 intent.
		if r.Evidence != nil {
			return ErrBoundary
		}
		expected := initialProviderJournalEvent{Intent: intentSHA, Index: 0, Operation: r.Operations[0]}
		for _, suffix := range []string{"pending", "confirmed"} {
			var event initialProviderJournalEvent
			if files.read("initial-provider-transition-0-"+suffix+".json", &event) != nil || event != expected {
				return ErrBoundary
			}
		}
		later := []string{"initial-provider-transition-effects-returned.json", "initial-provider-transition-complete.json"}
		for i := 1; i < len(r.Operations); i++ {
			for _, suffix := range []string{"pending", "confirmed"} {
				later = append(later, fmt.Sprintf("initial-provider-transition-%d-%s.json", i, suffix))
			}
		}
		for _, name := range later {
			if _, err := files.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return ErrBoundary
			}
		}
		sealed, err = measureSealedDirectory(base)
		base = filepath.Join(parent, "garm-config")
	case "sealed-d", "sealed-e":
		if _, e := readInitialProviderTransitionEvidence(files, r.Spec); e != nil || r.Evidence == nil {
			return ErrBoundary
		}
		sealed, err = measureStockConfiguration(r.Spec)
	default:
		return ErrBoundary
	}
	if err != nil || sealed["."].Device != device || !maps.Equal(sealed, r.Stage.Sealed) {
		return ErrBoundary
	}
	_, digest, err := initialReadBase(base)
	if err != nil || digest != r.Stage.BaseDigest {
		return ErrBoundary
	}
	for i, n := range []string{"garm.toml", "api-cert.pem", "api-key.pem"} {
		_, id, err := initialStockFileInfo(filepath.Join(base, n))
		if err != nil || id.Device != device || id.Inode != baseInodes[i] {
			return ErrBoundary
		}
	}
	db := filepath.Join(parent, "garm-state", "garm.db")
	real, err := filepath.EvalSymlinks(db)
	if err != nil || real != db {
		return ErrBoundary
	}
	_, id, err := initialStockFileInfo(db)
	if err != nil || id.Device != device || id.Inode != dbInode {
		return ErrBoundary
	}
	return nil
}

func retainedIntent(raw []byte, admin, intentSHA string) (initialProviderJournal, error) {
	var r initialProviderJournal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if hashBytes(raw) != intentSHA || dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || !validInitialProviderJournal(r) || r.Spec.AdminSecretDirectory != admin || r.Stage == nil || r.Completed != 0 || r.Pending || len(r.Stage.Names) != 2 || validateSealedConfigSet(r.Stage.Sealed, r.Stage.Names) != nil {
		return initialProviderJournal{}, ErrBoundary
	}

	return r, nil
}
