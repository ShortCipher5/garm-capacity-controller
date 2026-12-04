//go:build linux

package admission

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type syntheticSQLitePathInfo struct {
	mode os.FileMode
	stat any
}

func (s syntheticSQLitePathInfo) Name() string       { return "synthetic" }
func (s syntheticSQLitePathInfo) Size() int64        { return 0 }
func (s syntheticSQLitePathInfo) Mode() os.FileMode  { return s.mode }
func (s syntheticSQLitePathInfo) ModTime() time.Time { return time.Time{} }
func (s syntheticSQLitePathInfo) IsDir() bool        { return s.mode.IsDir() }
func (s syntheticSQLitePathInfo) Sys() any           { return s.stat }

func TestSQLitePrivateExportPathRequiresEffectiveOwner(t *testing.T) {
	for _, uid := range []uint32{0, 1000} {
		own := &syscall.Stat_t{Uid: uid}
		foreign := &syscall.Stat_t{Uid: uid + 1}
		for _, tc := range []struct {
			name, refusal string
			exists        bool
			parent, file  any
		}{
			{"owned source", "", true, own, own},
			{"owned destination", "", false, own, nil},
			{"foreign source parent", "parent directory", true, foreign, own},
			{"foreign source file", "regular file", true, own, foreign},
			{"foreign destination parent", "parent directory", false, foreign, nil},
			{"unknown source owner", "regular file", true, own, nil},
			{"unknown destination owner", "parent directory", false, nil, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := "/synthetic-private/ledger.db"
				got, err := sqlitePrivatePathWith(path, tc.exists, uid, func(name string) (os.FileInfo, error) {
					switch {
					case name == filepath.Dir(path):
						return syntheticSQLitePathInfo{mode: os.ModeDir | 0700, stat: tc.parent}, nil
					case name == path && tc.exists:
						return syntheticSQLitePathInfo{mode: 0600, stat: tc.file}, nil
					case name == path, name == path+"-wal", name == path+"-shm", name == path+"-journal":
						return nil, os.ErrNotExist
					default:
						t.Fatalf("unexpected path lookup: %q", name)
						return nil, errors.New("unexpected synthetic lookup")
					}
				})
				if tc.refusal == "" {
					if err != nil || got != path {
						t.Fatalf("owned private path refused: %q, %v", got, err)
					}
				} else if err == nil || got != "" || !strings.Contains(err.Error(), tc.refusal) {
					t.Fatalf("foreign or unknown owner accepted: %q, %v", got, err)
				}
			})
		}
	}
}
