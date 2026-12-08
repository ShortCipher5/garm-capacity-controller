//go:build linux

package nativeapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
)

func operationFixture() map[string]any {
	return map[string]any{"id": "12345678-1234-1234-1234-123456789abc", "class": "task", "resources": map[string]any{"instances": []string{"/1.0/instances/garm-native-1"}}, "status_code": 103, "err": ""}
}
func TestOperationRequiresExactUUIDAndResource(t *testing.T) {
	p, _ := fixturePolicy(t)
	encode := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
	op, e := parseOperation(encode(operationFixture()), p.DomainID(), p.Digest(), "garm-native-1")
	if e != nil || !op.Valid() || op.Outcome() != "accepted" {
		t.Fatal(op, e)
	}
	for i, mutate := range []func(map[string]any){func(m map[string]any) { m["id"] = "" }, func(m map[string]any) { m["class"] = "websocket" }, func(m map[string]any) { m["resources"] = map[string]any{"instances": []string{"/1.0/instances/other"}} }, func(m map[string]any) {
		m["resources"] = map[string]any{"instances": []string{"/1.0/instances/garm-native-1", "/1.0/instances/other"}}
	}, func(m map[string]any) { m["status_code"] = 0 }, func(m map[string]any) { m["err"] = "failed" }} {
		m := operationFixture()
		mutate(m)
		if _, e := parseOperation(encode(m), p.DomainID(), p.Digest(), "garm-native-1"); e == nil {
			t.Fatal("accepted", i)
		}
	}
	for code, want := range map[int]string{100: "accepted", 105: "accepted", 200: "succeeded", 400: "failed", 401: "failed"} {
		m := operationFixture()
		m["status_code"] = code
		o, e := parseOperation(encode(m), p.DomainID(), p.Digest(), "garm-native-1")
		if e != nil || o.Outcome() != want {
			t.Fatal(code, e)
		}
	}
}
func TestZeroNativeMutationInputsNeverSubmit(t *testing.T) {
	var c *Client
	if _, e := c.CreateStopped(t.Context(), Prepared{}); e == nil {
		t.Fatal("zero create")
	}
	if _, e := c.Start(t.Context(), Prepared{}, StoppedQuota{}); e == nil {
		t.Fatal("zero start")
	}
	if _, e := c.ObserveOperation(t.Context(), Operation{}); e == nil {
		t.Fatal("zero observation")
	}
}

type operationObservationFixtureTransport func(*http.Request) (*http.Response, error)

func (f operationObservationFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestObserveOperationRetainsOriginalTerminalResult(t *testing.T) {
	p, _ := fixturePolicy(t)
	initial := operationFixture()
	raw, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := parseOperation(raw, p.DomainID(), p.Digest(), "garm-native-1")
	if err != nil || accepted.Outcome() != "accepted" {
		t.Fatal("fixture lacks original accepted operation", err)
	}
	originalPath := "/1.0/operations/" + accepted.ID()

	var reply []byte
	requests := 0
	c := &Client{policy: p, http: &http.Client{Transport: operationObservationFixtureTransport(
		func(r *http.Request) (*http.Response, error) {
			requests++
			if r.Method != http.MethodGet || r.URL.Path != originalPath || r.URL.RawQuery != "" || r.Body != nil {
				t.Fatal("observing a held operation did not use the exact original read only")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(reply))}, nil
		},
	)}}
	setReply := func(id string, status int) {
		t.Helper()
		operation := operationFixture()
		operation["id"], operation["status_code"] = id, status
		var err error
		reply, err = json.Marshal(map[string]any{"type": "sync", "status_code": 200, "metadata": operation})
		if err != nil {
			t.Fatal(err)
		}
	}
	setReply(accepted.ID(), 200)
	terminal, err := c.ObserveOperation(t.Context(), accepted)
	if err != nil || terminal.ID() != accepted.ID() || terminal.Outcome() != "succeeded" || requests != 1 {
		t.Fatal("fixture lacks the exact observed terminal result", err)
	}

	for _, tc := range []struct {
		name   string
		id     string
		status int
	}{
		{"replacement operation on same instance", "abcdefab-1234-1234-1234-123456789abc", 200},
		{"running again", accepted.ID(), 103},
		{"different terminal result", accepted.ID(), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := requests
			setReply(tc.id, tc.status)
			next, err := c.ObserveOperation(t.Context(), terminal)
			if !errors.Is(err, ErrNative) || next != (Operation{}) || requests != before+1 {
				t.Fatal("changed response replaced exact terminal operation", err)
			}
		})
	}
	setReply(accepted.ID(), 200)
	next, err := c.ObserveOperation(t.Context(), terminal)
	if err != nil || next.ID() != terminal.ID() || next.Outcome() != terminal.Outcome() || requests != 5 {
		t.Fatal("identical read-only terminal observation did not remain valid", err)
	}
}
