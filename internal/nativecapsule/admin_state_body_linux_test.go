//go:build linux

package nativecapsule

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type testCapsuleStateBody struct {
	io.Reader
	closed bool
}

func (b *testCapsuleStateBody) Close() error { b.closed = true; return nil }

func TestPrepareCapsuleAdminStateRequest(t *testing.T) {
	// These inputs mirror current nativeapi.submit: bytes.NewReader, exact
	// START/STOP bytes and one application/json Content-Type header.
	start := `{"action":"start","timeout":-1,"force":false,"stateful":false}`
	stop := `{"action":"stop","timeout":30,"force":false,"stateful":false}`
	for _, body := range []string{start, stop} {
		t.Run(body, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://native.invalid/1.0/instances/runner-1/state", bytes.NewReader([]byte(body)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Fixture", "preserved")
			original := &testCapsuleStateBody{Reader: req.Body}
			req.Body = original
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader("not the checked body")), nil
			}
			out, ok := prepareCapsuleAdminStateRequest(req)
			if !ok || out == req || !original.closed || out.Context() != req.Context() ||
				out.ContentLength != req.ContentLength || out.Header.Get("X-Fixture") != "preserved" {
				t.Fatal("valid state request semantics changed")
			}
			for _, reader := range []func() (io.ReadCloser, error){func() (io.ReadCloser, error) { return out.Body, nil }, out.GetBody} {
				rc, err := reader()
				if err != nil {
					t.Fatal(err)
				}
				actual, err := io.ReadAll(rc)
				rc.Close()
				if err != nil || string(actual) != body {
					t.Fatal("unverified bytes reached transport", string(actual), err)
				}
			}
		})
	}
	for _, tc := range []struct {
		name, body string
		edit       func(*http.Request)
	}{
		{"restart", strings.Replace(start, "start", "restart", 1), nil},
		{"freeze", strings.Replace(start, "start", "freeze", 1), nil},
		{"forced state", strings.Replace(start, "false", "true ", 1), nil},
		{"ad hoc fields", strings.TrimSuffix(start, "}") + ",\"x\":0}", nil},
		{"duplicate action", strings.TrimSuffix(start, "}") + ",\"action\":\"start\"}", nil},
		{"length mismatch with trailing bytes", start + " ", func(r *http.Request) { r.ContentLength-- }},
		{"unknown length", start, func(r *http.Request) { r.ContentLength = -1 }},
		{"chunked", start, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
		{"encoded header", start, func(r *http.Request) { r.Header["cOnTeNt-EnCoDiNg"] = []string{"gzip"} }},
		{"manual length header", start, func(r *http.Request) { r.Header["cOnTeNt-LeNgTh"] = []string{"61"} }},
		{"manual trailer header", start, func(r *http.Request) { r.Header["tRaIlEr"] = []string{"x-fixture"} }},
		{"nonempty trailer", start, func(r *http.Request) { r.Trailer = http.Header{"X-Fixture": []string{"value"}} }},
		{"duplicate content type", start, func(r *http.Request) { r.Header["content-type"] = []string{"application/json"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPut, "http://native.invalid/1.0/instances/runner-1/state", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			body := &testCapsuleStateBody{Reader: req.Body}
			req.Body = body
			if tc.edit != nil {
				tc.edit(req)
			}
			if out, ok := prepareCapsuleAdminStateRequest(req); ok || out != nil || !body.closed {
				t.Fatal("invalid state body accepted or left open")
			}
		})
	}
}

func TestPrepareCapsuleAdminStateRequestLeavesNonPUTUntouched(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodDelete} {
		req, err := http.NewRequest(method, "http://native.invalid/1.0/instances", nil)
		if err != nil {
			t.Fatal(err)
		}
		if out, ok := prepareCapsuleAdminStateRequest(req); !ok || out != req {
			t.Fatal("state guard changed another method")
		}
	}
}

type callbackCapsuleStateBody struct {
	io.Reader
	onRead, onClose func()
	closeCount      int
}

func (b *callbackCapsuleStateBody) Read(p []byte) (int, error) {
	b.onRead()
	return b.Reader.Read(p)
}

func (b *callbackCapsuleStateBody) Close() error {
	b.closeCount++
	b.onClose()
	return nil
}

func TestPrepareCapsuleAdminStateRequestFreezesMetadataBeforeCallbacks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://native.invalid/1.0/instances/runner-1/state", strings.NewReader(capsuleStartStateBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Fixture", "original")
	original := &callbackCapsuleStateBody{
		Reader: req.Body,
		onRead: func() {
			req.URL.Path = "/1.0"
			req.Method = http.MethodPatch
			req.Header.Set("X-Fixture", "changed during read")
			req.Trailer = http.Header{"X-Fixture": {"unexpected"}}
			req.ContentLength = 0
			req.GetBody = nil
			req.Body = http.NoBody
			*req = *req.WithContext(context.Background())
		},
		onClose: func() {
			req.Header.Set("Content-Type", "text/plain")
			req.URL.Host = "other.invalid"
		},
	}
	req.Body = original
	out, ok := prepareCapsuleAdminStateRequest(req)
	if !ok || original.closeCount != 1 || out == req || out.Context() != ctx ||
		out.URL.Host != "native.invalid" || out.URL.Path != "/1.0/instances/runner-1/state" ||
		out.Method != http.MethodPut || out.ContentLength != int64(len(capsuleStartStateBody)) ||
		out.Header.Get("Content-Type") != "application/json" || out.Header.Get("X-Fixture") != "original" ||
		len(out.Trailer) != 0 || out.GetBody == nil {
		t.Fatal("caller body callback changed validated request metadata")
	}
	defer out.Body.Close()
	copyBody, err := out.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer copyBody.Close()
	for _, src := range []io.Reader{out.Body, copyBody} {
		got, err := io.ReadAll(src)
		if err != nil || string(got) != capsuleStartStateBody {
			t.Fatal("callback altered validated body")
		}
	}
}
