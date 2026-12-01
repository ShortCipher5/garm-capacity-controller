//go:build linux

package nativeapi

import (
	"maps"
	"strings"
	"testing"
	"time"
)

func stoppedNICPreviewFixture(t *testing.T) (Prepared, map[string]any, Operation, string) {
	t.Helper()
	p, data := stoppedFixture(t)
	cfg := data["config"].(map[string]any)
	cfg[stoppedNICPreviewMACKey] = "00:16:3e:12:ab:cd"
	op := Operation{
		domain: cfg["user.garm-capacity.domain"].(string), policy: cfg["user.garm-capacity.policy"].(string),
		name: p.name, id: "42345678-1234-1234-1234-123456789abc", outcome: "succeeded", observed: time.Now(),
	}
	return p, data, op, cfg["volatile.uuid"].(string)
}

func TestStoppedNICPreviewRequiresSeparateOriginalMACAndUUID(t *testing.T) {
	p, first, create, uuid := stoppedNICPreviewFixture(t)
	original, err := captureOriginalStoppedNICPreview(encodeStopped(first), p, create, uuid)
	if err != nil {
		t.Fatal("exact original parsed", err)
	}
	_, current, _, _ := stoppedNICPreviewFixture(t)
	if err := original.verifyFresh(encodeStopped(current), p); err != nil {
		t.Fatal("same stopped assignment refused", err)
	}
	cfg := current["config"].(map[string]any)
	cfg[stoppedNICPreviewMACKey] = "00:16:3e:ab:cd:ef"
	if original.verifyFresh(encodeStopped(current), p) != ErrNative {
		t.Fatal("changed assignment accepted on the old UUID")
	}
	cfg[stoppedNICPreviewMACKey] = first["config"].(map[string]any)[stoppedNICPreviewMACKey]
	cfg["volatile.uuid"] = "52345678-1234-1234-1234-123456789abc"
	if original.verifyFresh(encodeStopped(current), p) != ErrNative {
		t.Fatal("same name/MAC replacement accepted")
	}
	if (originalStoppedNICPreview{}).verifyFresh(encodeStopped(first), p) != ErrNative {
		t.Fatal("later read minted absent original capture")
	}
	badPrepared := p
	badPrepared.digest = strings.Repeat("f", 64)
	if original.verifyFresh(encodeStopped(first), badPrepared) != ErrNative {
		t.Fatal("changed prepared input accepted")
	}
}

func TestStoppedNICPreviewFailsClosedOnMissingAmbiguousOrNoncanonicalMAC(t *testing.T) {
	for _, value := range []string{"", "00:16:3E:12:AB:CD", "00-16-3e-12-ab-cd", "00:00:00:00:00:00", "01:16:3e:12:ab:cd", "ff:ff:ff:ff:ff:ff", "00:16:3e:12:ab:cd:e0:f1"} {
		p, data, create, uuid := stoppedNICPreviewFixture(t)
		cfg := data["config"].(map[string]any)
		if value == "" {
			delete(cfg, stoppedNICPreviewMACKey)
		} else {
			cfg[stoppedNICPreviewMACKey] = value
		}
		if _, err := captureOriginalStoppedNICPreview(encodeStopped(data), p, create, uuid); err != ErrNative {
			t.Fatalf("missing or noncanonical MAC accepted: %q", value)
		}
	}
	for _, change := range []func(map[string]any){
		func(m map[string]any) {
			expanded := maps.Clone(m["config"].(map[string]any))
			expanded[stoppedNICPreviewMACKey] = "00:16:3e:ab:cd:ef"
			m["expanded_config"] = expanded
		},
		func(m map[string]any) {
			m["config"].(map[string]any)["volatile.eth1.hwaddr"] = "00:16:3e:ab:cd:ef"
		},
		func(m map[string]any) {
			m["devices"].(map[string]any)["eth0"].(map[string]any)["hwaddr"] = "00:16:3e:12:ab:cd"
		},
		func(m map[string]any) {
			m["devices"].(map[string]any)["eth0"].(map[string]any)["parent"] = "other-bridge"
		},
		func(m map[string]any) {
			m["status"], m["status_code"] = "Running", 103
		},
	} {
		p, data, create, uuid := stoppedNICPreviewFixture(t)
		change(data)
		if _, err := captureOriginalStoppedNICPreview(encodeStopped(data), p, create, uuid); err != ErrNative {
			t.Fatal("ambiguous or changed compiled scope accepted", err)
		}
	}
}

func TestStoppedNICPreviewRequiresSuccessfulBoundCreate(t *testing.T) {
	p, data, create, uuid := stoppedNICPreviewFixture(t)
	raw := encodeStopped(data)
	for _, change := range []func(*Operation){
		func(o *Operation) { o.outcome = "accepted" },
		func(o *Operation) { o.domain = strings.Repeat("f", 64) },
		func(o *Operation) { o.policy = strings.Repeat("e", 64) },
		func(o *Operation) { o.name = "same-other" },
		func(o *Operation) { o.id = "" },
	} {
		op := create
		change(&op)
		if _, err := captureOriginalStoppedNICPreview(raw, p, op, uuid); err != ErrNative {
			t.Fatal("unbound CREATE accepted", err)
		}
	}
	if _, err := captureOriginalStoppedNICPreview(raw, p, create, "92345678-1234-1234-1234-123456789abc"); err != ErrNative {
		t.Fatal("separately pinned UUID mismatch accepted", err)
	}
}
