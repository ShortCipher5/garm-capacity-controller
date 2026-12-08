package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDirHeadroomIsBoundToCurrentOuterFilesystem(t *testing.T) {
	a := fixtureDirAllocation()
	now := time.Now().UTC()
	challenge := strings.Repeat("c", 64)
	keeper := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	statement := DirHeadroomStatement{
		Version: DirHeadroomVersion, StorageBackend: DirStorageBackend, AllocationSHA256: a.Digest(), BackingDirectory: a.BackingDirectory,
		AvailableBytes: 0, Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(time.Second),
	}
	body, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(keeper, append([]byte(DirHeadroomVersion+"\x00"), body...))
	raw, err := json.Marshal(DirHeadroomEnvelope{statement, hex.EncodeToString(sig)})
	if err != nil {
		t.Fatal(err)
	}
	pinned := keeper.Public().(ed25519.PublicKey)
	evidence, err := VerifyDirHeadroom(raw, pinned, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	if available, _, ok := evidence.Current(a, now); !ok || available != 0 {
		t.Fatal("confirmed zero became unknown")
	}
	if _, _, ok := evidence.Current(a, statement.ExpiresAt); ok {
		t.Fatal("old headroom remained current")
	}
	a.BackingDirectory.Inode++
	if _, _, ok := evidence.Current(a, now); ok {
		t.Fatal("witness accepted for a replacement backing directory")
	}
	if _, err := VerifyDirHeadroom(raw, pinned, strings.Repeat("d", 64), now); err == nil {
		t.Fatal("replayed witness accepted for a new challenge")
	}
}
