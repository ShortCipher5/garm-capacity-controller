//go:build linux

package protectedinit

import (
	"os"
	"path/filepath"
	"time"
)

// consumeLaunchJournal is the shared one-shot boot marker. It must finish
// before any listener starts. Even an empty directory left by an interrupted
// attempt is consumed; neither boot path may adopt or clean it up.
func consumeLaunchJournal(journal string, record Record) error {
	if err := os.Mkdir(journal, 0700); err != nil {
		return ErrRefused
	}
	parent, err := os.Open(filepath.Dir(journal))
	if err != nil {
		return ErrRefused
	}
	err = parent.Sync()
	_ = parent.Close()
	if err != nil || writeRecord(journal, record) != nil {
		return ErrRefused
	}
	return nil
}

// finishListener is the common ordering for both PID1 entry points. It reaps
// all descendants, requires successful local interface closure, publishes the
// root terminal journal and only then allows an already requested halt. Its
// result is never a statement about a final GitHub job or host containment.
func finishListener(pid int, journal string, record Record, shutdown *shutdownGate, closeNetwork func() error) error {
	exit, err := reap(pid)
	if err != nil || closeNetwork() != nil {
		return ErrRefused
	}
	record.GuestNetworkClosed = true
	record.State = "process_tree_exited_unqualified"
	record.At = time.Now().UTC()
	record.ExitCode = exit
	if writeRecord(journal, record) != nil {
		return ErrRefused
	}
	shutdown.fenceCommitted()
	<-shutdown.done
	return nil
}
