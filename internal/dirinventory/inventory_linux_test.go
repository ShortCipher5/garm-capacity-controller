//go:build linux

package dirinventory_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestPhysicalHostChallengeRequiresAuthorizedOriginalCompleteObservation(t *testing.T) {
	mux := http.NewServeMux()
	srv, reader, foreign := testsupport.NativeTLS(t, mux)
	pin := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	observation := dirinventory.Observation{Host: "host-a", BootID: "630251ab-f9cb-4049-97f3-94ac7b5151ff", HostIdentitySHA256: strings.Repeat("a", 64), Generations: []dirinventory.Generation{}}
	handler, err := dirinventory.Handler(pin(reader.Certificates[0].Certificate[0]), func(ctx context.Context) (dirinventory.Observation, error) { return observation, nil })
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle(dirinventory.Path, handler)
	cfg := dirinventory.ClientConfig{Host: observation.Host, HostIdentitySHA256: observation.HostIdentitySHA256, Endpoint: srv.URL, ServerSPKI: pin(srv.Certificate().RawSubjectPublicKeyInfo)}
	enrolled, err := dirinventory.NewClient(cfg, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer enrolled.Close()
	outsider, err := dirinventory.NewClient(cfg, foreign)
	if err != nil {
		t.Fatal(err)
	}
	defer outsider.Close()
	ctx := context.Background()
	if got, err := enrolled.Inventory(ctx); err != nil || got.ObservedAt.IsZero() {
		t.Fatal(got, err)
	}
	if _, one, err := enrolled.InventoryEvidence(ctx); err != nil || len(one) == 0 {
		t.Fatal(err)
	} else if _, two, err := enrolled.InventoryEvidence(ctx); err != nil || len(two) == 0 || string(one) == string(two) {
		t.Fatal("reused challenge")
	}
	if _, evidence, err := outsider.InventoryEvidence(ctx); err == nil || evidence != nil {
		t.Fatal("same-CA foreign reader got host census")
	}
	observation.Generations = nil
	if _, err := enrolled.Inventory(ctx); err == nil {
		t.Fatal("missing census reported empty")
	}
	observation.Generations = []dirinventory.Generation{}
	observation.Host = "host-b"
	if _, err := enrolled.Inventory(ctx); err == nil {
		t.Fatal("wrong host accepted")
	}
}
