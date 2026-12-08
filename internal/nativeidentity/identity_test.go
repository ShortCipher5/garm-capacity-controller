package nativeidentity_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestNativeIdentityEvidenceRequiresActualPinnedHeldReceipt(t *testing.T) {
	var descriptor nativeidentity.Descriptor
	var mu sync.Mutex
	mode := ""
	createClaim := strings.Repeat("d", 64)
	startClaim := strings.Repeat("e", 64)
	domain := strings.Repeat("a", 64)
	server, controller, owner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == nativeidentity.Path {
			json.NewEncoder(w).Encode(descriptor)
			return
		}
		mu.Lock()
		m := mode
		mu.Unlock()
		if m == "redirect" {
			http.Redirect(w, r, "https://elsewhere.invalid", 302)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/v1/native/identities/") {
			w.WriteHeader(404)
			return
		}
		record := nativeidentity.IdentityRecord{PermitID: "permit", EnvelopeDigest: strings.Repeat("e", 64), ParentClaimID: strings.Repeat("f", 64), DomainID: domain, PolicyDigest: descriptor.PolicyDigest, NativeName: "runner", CreateStepClaimID: createClaim, CreateOperationID: "11111111-1111-4111-8111-111111111111", StartStepClaimID: startClaim, StartOperationID: "22222222-2222-4222-8222-222222222222", ResourceID: "33333333-3333-4333-8333-333333333333", Generation: "44444444-4444-4444-8444-444444444444", DatasetGUID: "12345"}
		switch m {
		case "wrong-claim":
			record.StartStepClaimID = strings.Repeat("0", 64)
		case "no-generation":
			record.Generation = ""
		case "nil-generation":
			record.Generation = "00000000-0000-0000-0000-000000000000"
		case "same-operation":
			record.StartOperationID = record.CreateOperationID
		case "guid":
			record.DatasetGUID = "0"
		}
		raw, _ := json.Marshal(record)
		if m == "duplicate" {
			raw = append([]byte(`{"permit_id":"duplicate",`), raw[1:]...)
		}
		w.Write(raw)
	}))
	descriptor = nativeidentity.Descriptor{DomainID: domain, PolicyDigest: strings.Repeat("b", 64), OwnerServerLeaf: nativeidentity.Fingerprint(server.TLS.Certificates[0].Certificate[0]), OwnerClientLeaf: nativeidentity.Fingerprint(owner.Certificates[0].Certificate[0]), NativeServerKey: strings.Repeat("c", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)), NativeScope: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")), NativeServerName: "native-fixture", NativeServerVersion: "6.0.4"}
	cfg := nativeidentity.Configuration{Endpoint: server.URL, TLS: controller, OwnerServerLeaf: descriptor.OwnerServerLeaf, OwnerClientLeaf: descriptor.OwnerClientLeaf, PolicyDigest: descriptor.PolicyDigest, DomainID: domain}
	ctx := context.Background()
	observation, e := nativeidentity.ObserveIdentity(ctx, cfg, startClaim)
	if e != nil || observation.Record().Generation != "44444444-4444-4444-8444-444444444444" || observation.Record().ResourceID != "33333333-3333-4333-8333-333333333333" {
		t.Fatal("held receipt not observed", e)
	}
	if (nativeidentity.IdentityObservation{}).Valid() || (nativeidentity.IdentityRecord{}).Valid() {
		t.Fatal("zero proof promoted")
	}
	for _, bad := range []string{"redirect", "duplicate", "wrong-claim", "no-generation", "nil-generation", "same-operation", "guid"} {
		mu.Lock()
		mode = bad
		mu.Unlock()
		if _, e := nativeidentity.ObserveIdentity(ctx, cfg, startClaim); e == nil {
			t.Fatal("identity accepted", bad)
		}
	}
	mu.Lock()
	mode = ""
	mu.Unlock()
	if _, e := nativeidentity.ObserveIdentity(ctx, cfg, createClaim); e == nil {
		t.Fatal("create claim served a start receipt")
	}
}
