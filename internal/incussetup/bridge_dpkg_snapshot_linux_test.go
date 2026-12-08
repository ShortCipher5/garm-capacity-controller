//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadBridgeDPKGSnapshotCandidateWholeDescriptor(t *testing.T) {
	// Deliberately non-status payload: the acquisition does not interpret it.
	want := strings.Repeat("candidate only\n", bridgeDPKGReadChunk/5)
	f, err := os.CreateTemp(t.TempDir(), "candidate")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.WriteString(f, want); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(1, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := readBridgeDPKGSnapshotCandidate(context.Background(), f)
	if err != nil || string(got.raw) != want || got.digest != sha256.Sum256([]byte(want)) {
		t.Fatalf("complete candidate len=%d, err=%v", len(got.raw), err)
	}
	if off, err := f.Seek(0, io.SeekCurrent); err != nil || off != 1 {
		t.Fatalf("read changed owner's descriptor offset: %d, %v", off, err)
	}
	if dir, err := os.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	} else {
		defer dir.Close()
		if partial, err := readBridgeDPKGSnapshotCandidate(context.Background(), dir); !errors.Is(err, errBridgeDPKGSnapshot) || partial.raw != nil {
			t.Fatal("directory accepted as regular file")
		}
	}
}

func TestReadBridgeDPKGDescriptorRefusesUnstableOrIncompleteBytes(t *testing.T) {
	const payload = "fixture bytes\n"
	for _, tc := range []string{"before failure", "after failure", "inode change", "device change", "ctime change", "mtime change",
		"size change", "removed file", "extra byte", "short read", "no EOF", "pre-cancel", "post-read cancellation",
		"oversized", "empty", "hard link", "nonregular"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := bridgeDPKGDescriptorState{dev: 3, ino: 7, links: 1, mode: unix.S_IFREG | 0600, size: int64(len(payload))}
			if tc == "pre-cancel" {
				cancel()
			} else if tc == "oversized" {
				p.size = maxBridgeDPKGStatusBytes + 1
			} else if tc == "empty" {
				p.size = 0
			} else if tc == "hard link" {
				p.links = 2
			} else if tc == "nonregular" {
				p.mode = unix.S_IFIFO
			}
			stats := 0
			stat := func() (bridgeDPKGDescriptorState, error) {
				stats++
				s := p
				if tc == "before failure" || (tc == "after failure" && stats == 2) {
					return s, io.ErrUnexpectedEOF
				}
				if stats == 2 {
					switch tc {
					case "inode change":
						s.ino++
					case "device change":
						s.dev++
					case "ctime change":
						s.ctime.Nsec++
					case "mtime change":
						s.mtime.Nsec++
					case "size change":
						s.size++
					case "removed file":
						s.links = 0
					}
				}
				return s, nil
			}
			reader := bytes.NewReader([]byte(payload))
			read := func(b []byte, off int64) (int, error) {
				if off == p.size {
					switch tc {
					case "extra byte":
						return 1, nil
					case "no EOF":
						return 0, nil
					}
				}
				if tc == "short read" {
					return 1, io.EOF
				}
				if tc == "post-read cancellation" {
					cancel()
				}
				return reader.ReadAt(b, off)
			}
			got, err := readBridgeDPKGDescriptor(ctx, stat, read)
			if !errors.Is(err, errBridgeDPKGSnapshot) || got.raw != nil || got.digest != ([sha256.Size]byte{}) {
				t.Fatalf("partial or unqualified bytes escaped: len=%d %v", len(got.raw), err)
			}
		})
	}
}
