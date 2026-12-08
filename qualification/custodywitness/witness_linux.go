//go:build linux

// Package custodywitness is a disposable qualification fixture, not runtime
// authorization. It retains a paired exact head on a third custodian's store.
package custodywitness

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrWitness = errors.New("independent generation witness unavailable or mismatched")

type Cursor struct {
	Generation uint64
	Digest     [32]byte
}

type Pair struct {
	Controller Cursor
	Owner      Cursor
}

type Witness struct {
	Directory string
	Authority [32]byte
	Scope     [32]byte
}

type record struct {
	Protocol  string
	Authority [32]byte
	Scope     [32]byte
	Head      Pair
}

const (
	protocol = "guarded-pair-witness/v1"
	headFile = "head.json"
	nextFile = "pending.json"
	maxBytes = 4096
)

func (c Cursor) valid() bool {
	return c.Generation > 0 && c.Digest != ([32]byte{})
}

func (p Pair) valid() bool {
	return p.Controller.valid() && p.Owner.valid()
}

func forward(old, next Cursor) bool {
	return next.Generation > old.Generation && next.Digest != old.Digest || old == next
}

func private(info os.FileInfo, directory bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	if directory {
		return info.Mode() == os.ModeDir|0700
	}
	return info.Mode() == 0600 && stat.Nlink == 1
}

func (w Witness) locked(use func(*os.Root, *os.File) error) error {
	if !filepath.IsAbs(w.Directory) || filepath.Clean(w.Directory) != w.Directory ||
		w.Directory == "/" || w.Authority == ([32]byte{}) || w.Scope == ([32]byte{}) {
		return ErrWitness
	}
	expected, err := os.Lstat(w.Directory)
	if err != nil || !private(expected, true) {
		return ErrWitness
	}
	root, err := os.OpenRoot(w.Directory)
	if err != nil {
		return ErrWitness
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return ErrWitness
	}
	defer dir.Close()
	current, err := dir.Stat()
	if err != nil || !private(current, true) || !os.SameFile(expected, current) ||
		syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return ErrWitness
	}
	// An interrupted publication is not a signal to reuse the old head.
	if _, err := root.Lstat(nextFile); !os.IsNotExist(err) {
		return ErrWitness
	}
	// If the preceding publisher could not confirm the directory fsync,
	// require a successful sync before trusting its readback.
	if dir.Sync() != nil {
		return ErrWitness
	}
	return use(root, dir)
}

func (w Witness) read(root *os.Root) (Pair, error) {
	var prev record
	expected, err := root.Lstat(headFile)
	if err != nil || !private(expected, false) || expected.Size() <= 0 || expected.Size() > maxBytes {
		return Pair{}, ErrWitness
	}
	f, err := root.OpenFile(headFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Pair{}, ErrWitness
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !private(current, false) || !os.SameFile(expected, current) {
		return Pair{}, ErrWitness
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(raw) > maxBytes || json.Unmarshal(raw, &prev) != nil ||
		prev.Protocol != protocol || prev.Authority != w.Authority || prev.Scope != w.Scope || !prev.Head.valid() {
		return Pair{}, ErrWitness
	}
	canonical, err := json.Marshal(prev)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Pair{}, ErrWitness
	}
	return prev.Head, nil
}

func (w Witness) publish(root *os.Root, dir *os.File, next Pair) error {
	raw, err := json.Marshal(record{Protocol: protocol, Authority: w.Authority, Scope: w.Scope, Head: next})
	if err != nil {
		return ErrWitness
	}
	f, err := root.OpenFile(nextFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrWitness
	}
	n, writeErr := f.Write(raw)
	syncErr, closeErr := f.Sync(), f.Close()
	if n != len(raw) || writeErr != nil || syncErr != nil || closeErr != nil ||
		root.Rename(nextFile, headFile) != nil || dir.Sync() != nil {
		return ErrWitness
	}
	return nil
}

// InitializeFresh provisions an empty, independently administered directory.
// The caller must verify first-use custody; never call this during recovery.
func (w Witness) InitializeFresh(initial Pair) error {
	if !initial.valid() {
		return ErrWitness
	}
	return w.locked(func(root *os.Root, dir *os.File) error {
		entries, err := dir.ReadDir(1)
		if err != io.EOF || len(entries) != 0 {
			return ErrWitness
		}
		return w.publish(root, dir, initial)
	})
}

// CheckExact verifies authenticated observations of the current controller
// and owner heads. It does not authenticate the caller who measured them.
func (w Witness) CheckExact(observed Pair) error {
	return w.locked(func(root *os.Root, _ *os.File) error {
		current, err := w.read(root)
		if err != nil || current != observed {
			return ErrWitness
		}
		return nil
	})
}

// Advance compares both exact prior heads and persists a forward-only pair.
// It is for an explicit quiescent checkpoint, not automatic mismatch repair.
// A caller cannot replace freshness, source authentication or crash recovery
// with this method. A lost publication acknowledgement requires inspection.
func (w Witness) Advance(expected, next Pair) error {
	if !next.valid() || expected == next || !forward(expected.Controller, next.Controller) ||
		!forward(expected.Owner, next.Owner) {
		return ErrWitness
	}
	return w.locked(func(root *os.Root, dir *os.File) error {
		current, err := w.read(root)
		if err != nil || current != expected {
			return ErrWitness
		}
		return w.publish(root, dir, next)
	})
}
