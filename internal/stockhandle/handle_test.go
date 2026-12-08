package stockhandle

import (
	"errors"
	"strings"
	"testing"
)

func TestHandleRoundTrip(t *testing.T) {
	seen := make(map[Handle]bool, 32)
	for range 32 {
		h, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if h == (Handle{}) || seen[h] {
			t.Fatal("zero or repeated handle")
		}
		seen[h] = true
		got, err := Parse(h.String())
		if err != nil || got != h {
			t.Fatalf("round trip failed: %v", err)
		}
	}
}

func TestHandleRejectsNoncanonicalAndLegacyValues(t *testing.T) {
	valid := prefix + strings.Repeat("A", 42) + "E"
	if _, err := Parse(valid); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "runner-a", "garm-orig-v2." + valid[len(prefix):], valid + "=",
		valid[:len(valid)-1], " " + valid, valid + "\n",
		valid[:len(valid)-1] + "F",            // Same decoded bytes with nonzero trailing bits.
		prefix + strings.Repeat("A", 43),      // Reserved zero.
		prefix + "/" + valid[len(prefix)+1:],  // Non-URL alphabet.
		prefix + "\n" + valid[len(prefix)+1:], // Decoder ignores newlines; canonical form may not.
	} {
		if got, err := Parse(bad); got != (Handle{}) || !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid handle %q", bad)
		}
	}
	if got := (Handle{}).String(); got != "" {
		t.Fatalf("nonempty zero string %q", got)
	}
}
