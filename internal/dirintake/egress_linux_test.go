//go:build linux

package dirintake

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNoDirectPathNFTablesCompileAndVerify(t *testing.T) {
	spec := MediatedEgressSpec{
		TableName:      "garm_dir_egress_a",
		GuestInterface: "veth_dir_a",
		GuestIP:        "10.200.1.2",
		HostTransitIP:  "10.200.1.1",
		BrokerPort:     9443,
	}
	if !spec.Valid() {
		t.Fatal("valid MediatedEgressSpec rejected")
	}
	objs, err := CompileNoDirectPathNFTables(spec)
	if err != nil {
		t.Fatalf("CompileNoDirectPathNFTables failed: %v", err)
	}
	txt, err := RenderNoDirectPathNFTablesText(spec)
	if err != nil || !strings.Contains(txt, "table inet garm_dir_egress_a") || !strings.Contains(txt, `iifname "veth_dir_a" drop`) {
		t.Fatalf("RenderNoDirectPathNFTablesText unexpected output: %q (%v)", txt, err)
	}

	// Simulate kernel `nft -j list table inet <table>` output with metainfo + handle fields.
	withKernelMeta := make([]nftObj, 0, len(objs)+1)
	withKernelMeta = append(withKernelMeta, nftObj{"metainfo": nftObj{"version": "1.1.1", "json_schema_version": 1}})
	for i, o := range objs {
		raw, _ := json.Marshal(o)
		var cp nftObj
		_ = json.Unmarshal(raw, &cp)
		for _, v := range cp {
			if m, ok := v.(map[string]any); ok {
				m["handle"] = i + 1
			}
		}
		withKernelMeta = append(withKernelMeta, cp)
	}
	goodJSON, _ := json.Marshal(nftObj{"nftables": withKernelMeta})

	if err := VerifyNoDirectPathNFTables(t.Context(), spec, func(context.Context, string) ([]byte, error) {
		return goodJSON, nil
	}); err != nil {
		t.Fatalf("VerifyNoDirectPathNFTables rejected exact matching table: %v", err)
	}

	// Missing table / nft error MUST hold!
	if err := VerifyNoDirectPathNFTables(t.Context(), spec, func(context.Context, string) ([]byte, error) {
		return nil, errors.New("No such file or directory")
	}); !errors.Is(err, ErrMediatedEgressUnproven) {
		t.Fatalf("missing nft table did not fail closed: %v", err)
	}

	// Extra permissive direct-443 rule MUST fail closed!
	tampered := append([]nftObj{}, withKernelMeta...)
	tampered = append(tampered, nftObj{"rule": nftObj{
		"family": "inet",
		"table":  spec.TableName,
		"chain":  "transit",
		"expr": []nftObj{
			nftMatch(nftPayload("tcp", "dport"), "==", 443),
			{"accept": nil},
		},
	}})
	tamperedJSON, _ := json.Marshal(nftObj{"nftables": tampered})
	if err := VerifyNoDirectPathNFTables(t.Context(), spec, func(context.Context, string) ([]byte, error) {
		return tamperedJSON, nil
	}); !errors.Is(err, ErrMediatedEgressUnproven) {
		t.Fatalf("tampered permissive nft table was accepted: %v", err)
	}

	// Missing transit drop rule MUST fail closed!
	truncatedJSON, _ := json.Marshal(nftObj{"nftables": withKernelMeta[:len(withKernelMeta)-1]})
	if err := VerifyNoDirectPathNFTables(t.Context(), spec, func(context.Context, string) ([]byte, error) {
		return truncatedJSON, nil
	}); !errors.Is(err, ErrMediatedEgressUnproven) {
		t.Fatalf("truncated nft table missing drop rule was accepted: %v", err)
	}

	// Invalid specs (public IP, loopback, same IP, empty table) MUST be rejected.
	for _, bad := range []MediatedEgressSpec{
		{TableName: "bad;name", GuestInterface: "veth0", GuestIP: "10.200.1.2", HostTransitIP: "10.200.1.1", BrokerPort: 9443},
		{TableName: "ok_tbl", GuestInterface: "veth0", GuestIP: "127.0.0.1", HostTransitIP: "10.200.1.1", BrokerPort: 9443},
		{TableName: "ok_tbl", GuestInterface: "veth0", GuestIP: "8.8.8.8", HostTransitIP: "10.200.1.1", BrokerPort: 9443},
		{TableName: "ok_tbl", GuestInterface: "veth0", GuestIP: "10.200.1.2", HostTransitIP: "10.200.1.2", BrokerPort: 9443},
		{TableName: "ok_tbl", GuestInterface: "veth0", GuestIP: "10.200.1.2", HostTransitIP: "10.200.1.1", BrokerPort: 0},
	} {
		if bad.Valid() {
			t.Fatalf("invalid egress spec accepted: %+v", bad)
		}
	}
}
