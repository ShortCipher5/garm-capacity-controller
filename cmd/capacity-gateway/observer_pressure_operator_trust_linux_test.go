//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func TestObserverPressureOperatorTrustRecordMapsOnlyExactCurrentPermit(t *testing.T) {
	publisher := observerPressureFixturePublicKey(97)
	envelope := sha256.Sum256([]byte("synthetic exact current signed envelope"))
	record := observerPressureOperatorTrustRecord{
		Version: observerPressureOperatorTrustVersion, Deployment: "isolated-fixture", Environment: "ci",
		CurrentEpoch: 91, PublisherEd25519PublicKey: hex.EncodeToString(publisher),
		CurrentEnvelopeSHA256: hex.EncodeToString(envelope[:]),
	}
	marshal := func(in observerPressureOperatorTrustRecord) []byte {
		t.Helper()
		out, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	valid := marshal(record)
	got, err := parseObserverPressureOperatorTrust(valid)
	if err != nil || got.deployment != record.Deployment || got.environment != record.Environment ||
		got.epoch != record.CurrentEpoch || !bytes.Equal(got.publisher, publisher) || got.envelopeSHA256 != envelope {
		t.Fatalf("exact root trust fields did not map into deployment verifier inputs: %v", err)
	}
	reject := func(raw []byte) {
		t.Helper()
		if got, err := parseObserverPressureOperatorTrust(raw); got.epoch != 0 || got.publisher != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("malformed operator record produced deployment trust")
		}
	}
	for _, body := range [][]byte{
		nil, make([]byte, maxObserverPressureOperatorTrustBytes+1), append(bytes.Clone(valid), '\n'),
		bytes.Replace(valid, []byte(`"version":1`), []byte(`"Version":1`), 1),
		bytes.Replace(valid, []byte(`"current_epoch":91`), []byte(`"current_epoch":91,"current_epoch":91`), 1),
		bytes.Replace(valid, []byte(`"current_epoch":91`), []byte(`"current_epoch":91,"config_path":"/tmp/substitute"`), 1),
	} {
		reject(body)
	}
	for name, change := range map[string]func(*observerPressureOperatorTrustRecord){
		"unknown schema": func(r *observerPressureOperatorTrustRecord) { r.Version++ },
		"missing epoch":  func(r *observerPressureOperatorTrustRecord) { r.CurrentEpoch = 0 },
		"bad scope":      func(r *observerPressureOperatorTrustRecord) { r.Deployment = "../fixture" },
		"missing env":    func(r *observerPressureOperatorTrustRecord) { r.Environment = "" },
		"all-zero key":   func(r *observerPressureOperatorTrustRecord) { r.PublisherEd25519PublicKey = strings.Repeat("0", 64) },
		"identity point": func(r *observerPressureOperatorTrustRecord) {
			r.PublisherEd25519PublicKey = "01" + strings.Repeat("00", 31)
		},
		"uppercase key": func(r *observerPressureOperatorTrustRecord) {
			r.PublisherEd25519PublicKey = strings.ToUpper(r.PublisherEd25519PublicKey)
		},
		"missing envelope":  func(r *observerPressureOperatorTrustRecord) { r.CurrentEnvelopeSHA256 = "" },
		"all-zero envelope": func(r *observerPressureOperatorTrustRecord) { r.CurrentEnvelopeSHA256 = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			x := record
			change(&x)
			reject(marshal(x))
		})
	}
}
