package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestCustodianOperatorCommandsNeverAssumeAnOriginalReceipt(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	h := func(x string) string { return strings.Repeat(x, 64) }
	c := configuration{Store: filepath.Join(dir, "custodian.db"), Binding: writeranchor.Binding{Authority: h("a"), Scope: h("b"), Lineage: h("c")}}
	genesis := writeranchor.Head{Epoch: 1, CheckpointSHA256: h("d")}
	marshal := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var output bytes.Buffer
	if e := command(ctx, "initialize", c, marshal(genesis), &output); e != nil {
		t.Fatal(e)
	}
	a := writeranchor.Advance{RequestID: h("1"), Previous: genesis, Next: writeranchor.Head{Epoch: 2, CheckpointSHA256: h("e")}}
	if e := command(ctx, "commit", c, marshal(a), io.Discard); !errors.Is(e, writeranchor.ErrConflict) {
		t.Fatal("no original hold, yet commit accepted", e)
	}
	if e := command(ctx, "prepare", c, marshal(a), &output); e != nil {
		t.Fatal(e)
	}
	output.Reset()
	if e := command(ctx, "commit", c, marshal(a), noOutput{}); !errors.Is(e, writeranchor.ErrUncertain) {
		t.Fatal("lost output not distinguished from exact observation", e)
	}
	want := []byte("{\"request_id\":\"" + a.RequestID + "\"}")
	if e := command(ctx, "inspect", c, want, &output); e != nil {
		t.Fatal(e)
	}
	var got writeranchor.Receipt
	if e := json.Unmarshal(output.Bytes(), &got); e != nil || got.Advance != a || got.State != "committed" {
		t.Fatalf("exact committed result missing: %+v %v", got, e)
	}
	if e := command(ctx, "commit", c, marshal(a), io.Discard); !errors.Is(e, writeranchor.ErrConflict) {
		t.Fatal("committed original repeated", e)
	}
}

type noOutput struct{}

func (noOutput) Write([]byte) (int, error) { return 0, errors.New("fixture output unavailable") }
