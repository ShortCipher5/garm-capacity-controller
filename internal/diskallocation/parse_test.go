package diskallocation

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// producerReceipt mirrors exactly what Facade.ObserveDiskAllocation in
// internal/gateway/disk_allocation_linux.go puts on the wire: canonical
// nonzero UUIDs for controller, pool, operation, stock instance, incus
// uuid and generation; name-syntax host, project, instance and server; a
// Hash-format reservation and SPKI pin; the qualified server version and a
// nonzero creation time.
func producerReceipt() Receipt {
	return Receipt{
		Controller:    "3f6f47d4-1f2a-4c2b-9a55-0d7e8f9a0b1c",
		Pool:          "8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
		Host:          "incus-eu-1",
		Reservation:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Operation:     "5b6c7d8e-9f0a-4b1c-8d2e-3f4a5b6c7d8e",
		StockInstance: "6c7d8e9f-0a1b-4c2d-9e3f-4a5b6c7d8e9f",
		Project:       "garm-pool-1",
		Instance:      "runner-7",
		UUID:          "7d8e9f0a-1b2c-4d3e-8f4a-5b6c7d8e9f0a",
		Generation:    "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
		Created:       time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Server:        "incus-1",
		Version:       "6.0.4",
		ServerSPKI:    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
	}
}

// encodeProducer renders the receipt exactly as the producer's HTTP
// observer does: json.NewEncoder over the response, one trailing newline.
func encodeProducer(t *testing.T, r Receipt) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(r); err != nil {
		t.Fatalf("encode producer receipt: %v", err)
	}
	return buf.Bytes()
}

// remap renders the same fields as a sorted-key map, a valid JSON document
// whose bytes differ from the producer's canonical struct order.
func remap(t *testing.T, r Receipt, mutate func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(encodeProducer(t, r), &m); err != nil {
		t.Fatalf("decode receipt to map: %v", err)
	}
	mutate(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode mutated map: %v", err)
	}
	return append(raw, '\n')
}

func TestParseAcceptsProducerReceipt(t *testing.T) {
	want := producerReceipt()
	raw := encodeProducer(t, want)
	got, ok := Parse(raw, want.Host, want.Reservation)
	if !ok {
		t.Fatal("Parse rejected the producer's own encoding")
	}
	if got != want {
		t.Fatalf("Parse = %+v, want %+v", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	valid := producerReceipt()
	body := encodeProducer(t, valid)
	host, key := valid.Host, valid.Reservation
	withField := func(field, value string) Receipt {
		r := valid
		switch field {
		case "controller":
			r.Controller = value
		case "pool":
			r.Pool = value
		case "host":
			r.Host = value
		case "reservation":
			r.Reservation = value
		case "create_operation":
			r.Operation = value
		case "stock_instance":
			r.StockInstance = value
		case "project":
			r.Project = value
		case "instance":
			r.Instance = value
		case "incus_uuid":
			r.UUID = value
		case "incus_generation":
			r.Generation = value
		case "server":
			r.Server = value
		case "version":
			r.Version = value
		case "server_spki":
			r.ServerSPKI = value
		}
		return r
	}
	pretty, err := json.MarshalIndent(valid, "", "  ")
	if err != nil {
		t.Fatalf("indent receipt: %v", err)
	}
	cases := []struct {
		name string
		raw  []byte
		host string
		key  string
	}{
		{name: "wrong host", raw: body, host: "incus-eu-2", key: key},
		{name: "wrong reservation", raw: body, host: host, key: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
		{name: "receipt host differs from caller", raw: encodeProducer(t, withField("host", "incus-eu-2")), host: host, key: key},
		{name: "receipt reservation differs from caller", raw: encodeProducer(t, withField("reservation", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")), host: host, key: key},
		{name: "caller host empty", raw: body, host: "", key: key},
		{name: "caller host not a name", raw: body, host: "incus_eu_1", key: key},
		{name: "caller reservation uppercase", raw: body, host: host, key: strings.ToUpper(key)},
		{name: "caller reservation short", raw: body, host: host, key: key[:62]},
		{name: "caller reservation zero", raw: body, host: host, key: strings.Repeat("0", 64)},
		{name: "empty body", raw: nil, host: host, key: key},
		{name: "not json", raw: []byte("receipt\n"), host: host, key: key},
		{name: "invalid utf8", raw: []byte{0xff, 0xfe, 0xfd}, host: host, key: key},
		{name: "truncated", raw: body[:len(body)/2], host: host, key: key},
		{name: "json null", raw: []byte("null\n"), host: host, key: key},
		{name: "oversized", raw: append(bytes.Clone(body), bytes.Repeat([]byte{' '}, MaxBody)...), host: host, key: key},
		{name: "missing trailing newline", raw: bytes.TrimRight(body, "\n"), host: host, key: key},
		{name: "extra trailing newline", raw: append(bytes.Clone(body), '\n'), host: host, key: key},
		{name: "trailing data", raw: append(bytes.Clone(body), "{}"...), host: host, key: key},
		{name: "pretty printed", raw: append(pretty, '\n'), host: host, key: key},
		{name: "sorted field order", raw: remap(t, valid, func(map[string]any) {}), host: host, key: key},
		{name: "unknown field", raw: remap(t, valid, func(m map[string]any) { m["site"] = "eu" }), host: host, key: key},
		{name: "duplicate field", raw: []byte(strings.Replace(string(body), `"host":"`+host+`"`, `"host":"`+host+`","host":"`+host+`"`, 1)), host: host, key: key},
		{name: "duplicate field last wins", raw: []byte(strings.Replace(string(body), `"host":"`+host+`"`, `"host":"elsewhere","host":"`+host+`"`, 1)), host: host, key: key},
		{name: "missing identity field", raw: remap(t, valid, func(m map[string]any) { delete(m, "incus_uuid") }), host: host, key: key},
		{name: "empty controller", raw: encodeProducer(t, withField("controller", "")), host: host, key: key},
		{name: "controller not uuid", raw: encodeProducer(t, withField("controller", "controller-1")), host: host, key: key},
		{name: "zero pool uuid", raw: encodeProducer(t, withField("pool", "00000000-0000-0000-0000-000000000000")), host: host, key: key},
		{name: "uppercase uuid", raw: encodeProducer(t, withField("incus_uuid", strings.ToUpper(valid.UUID))), host: host, key: key},
		{name: "uuid without dashes", raw: encodeProducer(t, withField("incus_generation", strings.ReplaceAll(valid.Generation, "-", ""))), host: host, key: key},
		{name: "stock instance not uuid", raw: encodeProducer(t, withField("stock_instance", "7d8e9f0a1b2c4d3e")), host: host, key: key},
		{name: "operation empty", raw: encodeProducer(t, withField("create_operation", "")), host: host, key: key},
		{name: "project not a name", raw: encodeProducer(t, withField("project", "-garm")), host: host, key: key},
		{name: "instance not a name", raw: encodeProducer(t, withField("instance", "runner_7")), host: host, key: key},
		{name: "server name too long", raw: encodeProducer(t, withField("server", strings.Repeat("a", 64))), host: host, key: key},
		{name: "spki uppercase", raw: encodeProducer(t, withField("server_spki", strings.ToUpper(valid.ServerSPKI))), host: host, key: key},
		{name: "spki zero", raw: encodeProducer(t, withField("server_spki", strings.Repeat("0", 64))), host: host, key: key},
		{name: "spki short", raw: encodeProducer(t, withField("server_spki", valid.ServerSPKI[:62])), host: host, key: key},
		{name: "spki not hex", raw: encodeProducer(t, withField("server_spki", strings.Repeat("zz", 32))), host: host, key: key},
		{name: "unsupported version", raw: encodeProducer(t, withField("version", "6.0.5")), host: host, key: key},
		{name: "empty version", raw: encodeProducer(t, withField("version", "")), host: host, key: key},
	}
	zero := valid
	zero.Created = time.Time{}
	cases = append(cases, struct {
		name string
		raw  []byte
		host string
		key  string
	}{name: "zero created", raw: encodeProducer(t, zero), host: host, key: key})
	// Fractional seconds that do not round-trip byte-identically are not
	// the producer's canonical encoding. (An offset form that does round
	// trip, like +01:00, is canonical by definition of the wire format and
	// is accepted, exactly as in the draft receiver.)
	cases = append(cases, struct {
		name string
		raw  []byte
		host string
		key  string
	}{name: "created not canonical", raw: []byte(strings.Replace(string(body), `"created_at":"2026-11-30T12:00:00Z"`, `"created_at":"2026-11-30T12:00:00.000Z"`, 1)), host: host, key: key})
	for _, c := range cases {
		if got, ok := Parse(c.raw, c.host, c.key); ok {
			t.Errorf("%s: Parse accepted %+v", c.name, got)
		}
	}
}

func TestParseBoundsBeforeDecoding(t *testing.T) {
	valid := producerReceipt()
	body := encodeProducer(t, valid)
	if len(body) > MaxBody {
		t.Fatalf("producer body %d bytes exceeds MaxBody %d", len(body), MaxBody)
	}
	// Exactly MaxBody bytes is within the bound but still not canonical.
	padded := append(bytes.Clone(body), bytes.Repeat([]byte{' '}, MaxBody-len(body))...)
	if _, ok := Parse(padded, valid.Host, valid.Reservation); ok {
		t.Error("Parse accepted space-padded body")
	}
}
