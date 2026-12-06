//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseGuestOriginMetadata(t *testing.T) {
	const (
		instName = "runner-a"
		resUUID  = "11111111-1111-4111-8111-111111111111"
		genUUID  = "22222222-2222-4222-8222-222222222222"
	)
	now := time.Now().UTC().Truncate(time.Second)
	created := now.Add(-2 * time.Minute)
	started := now.Add(-time.Minute)

	makePayload := func(mutate func(map[string]any, map[string]string)) []byte {
		cfg := map[string]string{
			"volatile.uuid":            resUUID,
			"volatile.uuid.generation": genUUID,
		}
		meta := map[string]any{
			"name":         instName,
			"type":         "container",
			"status":       "Running",
			"status_code":  103,
			"created_at":   created.Format(time.RFC3339Nano),
			"last_used_at": started.Format(time.RFC3339Nano),
			"config":       cfg,
		}
		if mutate != nil {
			mutate(meta, cfg)
		}
		raw, err := json.Marshal(map[string]any{
			"type":        "sync",
			"status_code": 200,
			"metadata":    meta,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	gotGen, gotCreated, gotStarted, err := parseGuestOriginMetadata(makePayload(nil), instName, resUUID, now)
	if err != nil || gotGen != genUUID || !gotCreated.Equal(created) || !gotStarted.Equal(started) {
		t.Fatalf("valid metadata rejected: gen=%q created=%v started=%v err=%v", gotGen, gotCreated, gotStarted, err)
	}

	for caseName, mutate := range map[string]func(map[string]any, map[string]string){
		"same-name replacement uuid": func(_ map[string]any, cfg map[string]string) {
			cfg["volatile.uuid"] = "99999999-9999-4999-8999-999999999999"
		},
		"missing generation": func(_ map[string]any, cfg map[string]string) {
			delete(cfg, "volatile.uuid.generation")
		},
		"invalid generation": func(_ map[string]any, cfg map[string]string) {
			cfg["volatile.uuid.generation"] = "not-a-uuid"
		},
		"stopped instance": func(meta map[string]any, _ map[string]string) {
			meta["status"] = "Stopped"
			meta["status_code"] = 102
		},
		"wrong name": func(meta map[string]any, _ map[string]string) {
			meta["name"] = "runner-b"
		},
		"created after started": func(meta map[string]any, _ map[string]string) {
			meta["created_at"] = started.Add(time.Second).Format(time.RFC3339Nano)
		},
		"started in future": func(meta map[string]any, _ map[string]string) {
			meta["last_used_at"] = now.Add(time.Second).Format(time.RFC3339Nano)
		},
		"missing created_at": func(meta map[string]any, _ map[string]string) {
			delete(meta, "created_at")
		},
		"missing last_used_at": func(meta map[string]any, _ map[string]string) {
			delete(meta, "last_used_at")
		},
	} {
		t.Run(caseName, func(t *testing.T) {
			if _, _, _, err := parseGuestOriginMetadata(makePayload(mutate), instName, resUUID, now); !errors.Is(err, ErrNative) {
				t.Fatalf("expected ErrNative for %s, got %v", caseName, err)
			}
		})
	}
}

func TestGuestCounterWorkloadObserveOriginRefusesUnretainedOrUnscoped(t *testing.T) {
	digest := strings.Repeat("1", 64)
	domain := strings.Repeat("2", 64)
	daemon := Identity{
		domain: domain, key: strings.Repeat("3", 64), origin: strings.Repeat("4", 64),
		scope: strings.Repeat("5", 64), server: "capsule", version: NativeVersion,
		observed: time.Unix(1, 0).UTC(),
	}
	c := &Client{policy: Policy{spec: PolicySpec{DomainID: domain}, digest: digest}, identity: daemon}
	g := GuestIncarnation{client: c, resource: "11111111-1111-4111-8111-111111111111", name: "runner-a", policy: digest}
	w := GuestCounterWorkload{original: g, policy: digest, daemon: daemon}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, canceled, context.Background()} {
		if origin, err := w.ObserveOrigin(ctx, c, g); !errors.Is(err, ErrNative) || origin.Current() || origin.ResourceID() != "" {
			t.Fatalf("unretained workload yielded origin: %+v err=%v", origin, err)
		}
	}
	var zero GuestCounterOrigin
	if zero.Current() || zero.CurrentFor(c, g) {
		t.Fatal("zero GuestCounterOrigin reported current")
	}
	if pid, f, err := zero.OpenWorkload(context.Background()); pid != 0 || f != nil || !errors.Is(err, ErrNative) {
		t.Fatal("zero GuestCounterOrigin opened descriptor")
	}
}
