//go:build linux

package incussetup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadBridgeDPKGJournalCandidateUsesFreshCursor(t *testing.T) {
	for _, name := range []string{"", "0000", "tmp.i", "unrecognized"} {
		t.Run("entry="+name, func(t *testing.T) {
			path := t.TempDir()
			if name != "" {
				if err := os.WriteFile(filepath.Join(path, name), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			// Exhaust the caller's cursor. The independent observation must
			// still find any real entry and must not reposition the caller.
			if _, err := dir.Readdirnames(-1); err != nil {
				t.Fatal(err)
			}
			got, err := readBridgeDPKGJournalCandidate(context.Background(), dir)
			if name != "" {
				if !errors.Is(err, errBridgeDPKGJournalNotEmpty) || got != (bridgeDPKGJournalCandidate{}) {
					t.Fatalf("nonempty journal observation escaped: %+v %v", got, err)
				}
			} else if err != nil || got.observed.ino == 0 {
				t.Fatalf("empty directory candidate refused: %v", err)
			}
			if entries, err := dir.Readdirnames(1); len(entries) != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("caller's descriptor changed: %q %v", entries, err)
			}
		})
	}
}

func TestReadBridgeDPKGJournalRefusesUnboundOrIncompleteScan(t *testing.T) {
	for _, fault := range []string{"non-directory", "open error", "cursor mismatched", "cursor changed",
		"original changed", "read error", "no EOF", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			base := bridgeDPKGDescriptorState{mode: unix.S_IFDIR | 0700, dev: 5, ino: 6, links: 1}
			if fault == "non-directory" {
				base.mode = unix.S_IFREG | 0600
			}
			outerStats, cursorStats, opens, closes := 0, 0, 0, 0
			stat := func() (bridgeDPKGDescriptorState, error) {
				outerStats++
				s := base
				if fault == "original changed" && outerStats == 2 {
					s.ctime.Nsec++
				}
				return s, nil
			}
			open := func() (bridgeDPKGJournalCursor, error) {
				if fault == "open error" {
					return bridgeDPKGJournalCursor{}, io.ErrClosedPipe
				}
				opens++
				return bridgeDPKGJournalCursor{
					stat: func() (bridgeDPKGDescriptorState, error) {
						cursorStats++
						s := base
						if fault == "cursor mismatched" && cursorStats == 1 {
							s.ino++
						}
						if fault == "cursor changed" && cursorStats == 2 {
							s.mtime.Nsec++
						}
						return s, nil
					},
					read: func() ([]string, error) {
						switch fault {
						case "read error":
							return nil, io.ErrUnexpectedEOF
						case "no EOF":
							return nil, nil
						case "canceled":
							cancel()
						}
						return nil, io.EOF
					},
					close: func() { closes++ },
				}, nil
			}
			got, err := readBridgeDPKGJournalDirectory(ctx, stat, open)
			if !errors.Is(err, errBridgeDPKGJournalUnavailable) || got != (bridgeDPKGJournalCandidate{}) || opens != closes {
				t.Fatalf("incomplete directory observation escaped or cursor leaked: %+v, %v", got, err)
			}
		})
	}
}
