//go:build linux

package incussetup

import (
	"context"
	"encoding/binary"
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
					read: func(buf []byte) (int, error) {
						switch fault {
						case "read error":
							return 0, io.ErrUnexpectedEOF
						case "no EOF":
							return copy(buf, bridgeFixtureDirent("..", 5)), nil
						case "canceled":
							cancel()
						}
						return 0, nil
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

func bridgeFixtureDirent(name string, inode uint64) []byte {
	size := (bridgeDPKGDirName + len(name) + 1 + bridgeDPKGDirAlign - 1) &^ (bridgeDPKGDirAlign - 1)
	row := make([]byte, size)
	binary.NativeEndian.PutUint64(row[:8], inode)
	binary.NativeEndian.PutUint16(row[bridgeDPKGDirReclen:bridgeDPKGDirReclen+2], uint16(size))
	copy(row[bridgeDPKGDirName:], name)
	return row
}

func TestConfirmBridgeDPKGJournalEOFUsesUnfilteredKernelRecords(t *testing.T) {
	dot := bridgeFixtureDirent(".", 9)
	dotdot := bridgeFixtureDirent("..", 22)
	dots := append(append([]byte{}, dot...), dotdot...)
	beforeEOF := 0
	err := confirmBridgeDPKGJournalEOF(context.Background(), func(buf []byte) (int, error) {
		beforeEOF++
		if beforeEOF == 1 {
			return copy(buf, dots), nil
		}
		return 0, nil
	})
	if err != nil || beforeEOF != 2 {
		t.Fatalf("dot records require real EOF: calls=%d, %v", beforeEOF, err)
	}
	for _, name := range []string{"0000", "tmp.i", "...", ".hidden"} {
		data := append(append([]byte{}, dots...), bridgeFixtureDirent(name, 0)...)
		err := confirmBridgeDPKGJournalEOF(context.Background(), func(buf []byte) (int, error) {
			return copy(buf, data), nil
		})
		if !errors.Is(err, errBridgeDPKGJournalNotEmpty) {
			t.Fatalf("inode-zero entry %q did not block: %v", name, err)
		}
	}
	for _, fault := range []struct {
		n   int
		err error
	}{{0, io.EOF}, {-1, nil}, {bridgeDPKGDirReadBytes + 1, nil}} {
		if err := confirmBridgeDPKGJournalEOF(context.Background(), func([]byte) (int, error) {
			return fault.n, fault.err
		}); !errors.Is(err, errBridgeDPKGJournalUnavailable) {
			t.Fatalf("invalid syscall result accepted: count=%d source err=%v observation err=%v", fault.n, fault.err, err)
		}
	}
}

func TestInspectBridgeDPKGDirentsRejectsMalformedRecords(t *testing.T) {
	for name, raw := range map[string][]byte{
		"truncated header": bridgeFixtureDirent(".", 9)[:bridgeDPKGDirName-1],
		"truncated body":   bridgeFixtureDirent(".", 9)[:bridgeDPKGDirName+1],
		"no terminator":    bytesWithoutBridgeDirentTerminator(),
		"empty name":       bridgeFixtureDirent("", 9),
		"path separator":   bridgeFixtureDirent("./0", 9),
		"trailing byte":    append(bridgeFixtureDirent(".", 9), 0),
		"duplicate dot":    append(bridgeFixtureDirent(".", 9), bridgeFixtureDirent(".", 9)...),
	} {
		t.Run(name, func(t *testing.T) {
			var dots uint8
			if err := inspectBridgeDPKGDirents(raw, &dots); !errors.Is(err, errBridgeDPKGJournalUnavailable) {
				t.Fatalf("malformed journal record accepted: %v", err)
			}
		})
	}
}

func bytesWithoutBridgeDirentTerminator() []byte {
	row := bridgeFixtureDirent(".", 9)
	for i := bridgeDPKGDirName; i < len(row); i++ {
		row[i] = '.'
	}
	return row
}
